"""Notifications that did not arrive. A message was tried once, in the second of the event, and that is when an address on
the internet is least likely to answer: "the tunnel is down", "unreachable from outside" and "Docker does not answer" come
with a broken network. What was lost was lost for good (a failed deploy is told once, a finding once a day), and an address
that takes nothing any more, such as a webhook somebody deleted, was a line in the journal.

Now a message that fails waits here. The watchdog sends it again until the address answers, with the time it is from; more
than SINGLY of them arrive as one. While nothing gets through, the doctor and `pctl notify` say so: the only other way to
its owner that the server has."""
from __future__ import annotations

import contextlib
import itertools
import json
import os
import re
import secrets
import time

import clock
import issues
import notify
import safefs

UNSENT, WAY, LOCK = "notify-unsent.jsonl", "notify-way.json", "notify-unsent.lock"
MAX_BYTES, KEPT_S = 256 << 10, 7 * clock.DAY
SINGLY, LISTED = 3, 25
SILENT_S = 600                                        # a receiver that starts again is not worth a finding
BOX, BOX_MAX = "notices", 50                          # what Bridge has to say: a file each, in a directory it can write to
# only these, and only a name with each: a Bridge that was taken over cannot make root send its owner advice of its own
FROM_BRIDGE = ("console.signin_closed", "mcp.code_reuse", "mcp.refresh_reuse", "mcp.granted", "user.joined", "user.reset_done",
               "user.passkey_added", "user.password_changed")
NAMES = ("ts", "event", "client", "email", "role")
NOT_THIS_ONE = (400, 405, 406, 413, 415, 422)         # the address answers, and will never take this message


def _root() -> bool:
    return os.geteuid() == 0 and os.environ.get("PAAS_SANDBOXED") != "1"     # Bridge reads these files; root's runs write them


def _way(ctx) -> dict:
    with contextlib.suppress(OSError, ValueError):
        got = safefs.load_json(ctx.state / WAY)
        return got if isinstance(got, dict) else {}
    return {}


def _lines(ctx) -> list[str]:
    with contextlib.suppress(OSError):
        return [x for x in safefs.read_text(ctx.state / UNSENT, "replace", 2 * MAX_BYTES).splitlines() if x.strip()]
    return []


def _rec(line: str) -> dict:
    with contextlib.suppress(ValueError, RecursionError):
        rec = json.loads(line)
        return rec if isinstance(rec, dict) and notify.wanted(str(rec.get("event"))) else {}
    return {}


def _failed(ctx, why: str, since: str, at: float) -> None:
    was = _way(ctx)
    safefs.replace_in_dir(ctx.state / WAY, json.dumps({"since": was.get("since") or since, "t": was.get("t") or at, "last": at,
                                                       "tries": int(was.get("tries") or 0) + 1, "error": re.sub(r"^<urlopen error (?:\[Errno -?\d+\] )?(.*)>$", r"\1", why)[:200]}))


def _leave(ctx, rec: dict) -> None:
    """In Bridge: for the watchdog, within the minute. A sign-in does not wait for an address on the internet."""
    said = {k: str(rec[k])[:120] for k in NAMES if rec.get(k)}
    if "email" in said:                                # it leaves the server: enough to know who
        said["email"] = re.sub(r"^(.).*@", r"\1…@", said["email"])
    d = ctx.state / BOX
    with contextlib.suppress(OSError):
        if len(os.listdir(d)) < BOX_MAX:
            safefs.replace_in_dir(d / f"{time.time_ns()}-{secrets.token_hex(4)}.json", json.dumps(said))


def _from_bridge(ctx) -> list[dict]:
    """Root takes them. Whatever lies there is Bridge's to choose: no link is followed, a size is bounded, only the known
    kinds and fields are read, and it is gone afterwards."""
    d, out = ctx.state / BOX, []
    with contextlib.suppress(OSError):
        with os.scandir(d) as it:
            names = sorted(e.name for e in itertools.islice(it, 10 * BOX_MAX))
        if not names:
            return []
        fd = safefs.open_dir(d, trees={ctx.state}, create=False)
        try:
            for name in names:
                with contextlib.suppress(OSError, ValueError):
                    rec = safefs.load_json(d / name, 4096, trees={ctx.state}) if name.endswith(".json") else None
                    if isinstance(rec, dict) and rec.get("event") in FROM_BRIDGE and clock.within(rec.get("ts"), clock.DAY):
                        out.append({k: str(rec[k])[:120] for k in NAMES if rec.get(k)})
                with contextlib.suppress(OSError):     # a directory of its making stays, and is looked at again
                    os.unlink(name, dir_fd=fd)
        finally:
            os.close(fd)
    return out[:BOX_MAX]


def tell(ctx, rec: dict, instance: str | None, redact, log) -> None:
    """notify.tell for an event of now; what does not arrive waits."""
    if os.environ.get("PAAS_SANDBOXED") == "1":
        return _leave(ctx, rec) if rec["event"] in FROM_BRIDGE else notify.tell(ctx, rec, instance, redact, log)
    arrived = [notify.wanted(rec["event"])]

    def lost(level, msg, error=""):
        arrived.clear()
        log(level, msg, error=error)
        if _root():
            with contextlib.suppress(OSError):
                line = redact(json.dumps(rec, default=str))
                with safefs.dir_lock(ctx.state / LOCK):
                    have = _lines(ctx)
                    while have and sum(map(len, have)) + len(line) > MAX_BYTES:
                        have.pop(0)                       # the newest say more of what is so now
                    safefs.replace_in_dir(ctx.state / UNSENT, "\n".join([*have, line]) + "\n")
                _failed(ctx, redact(error), str(rec.get("ts")), time.time())
    notify.tell(ctx, rec, instance, redact, lost)
    if any(arrived) and _root() and (way := _way(ctx)):               # the address answers again: the next pass need not wait
        with contextlib.suppress(OSError):
            safefs.replace_in_dir(ctx.state / WAY, json.dumps({**way, "last": 0}))


def _pause(tries: int) -> int:
    return 50 if tries <= 10 else 600 - 10                # every pass of the watchdog at first, then every tenth


def _as_one(recs: list[dict]) -> dict:
    order = {"urgent": 0, "high": 1, "default": 2, "low": 3}
    said = [{"ts": r.get("ts"), "event": r["event"], **dict(zip(("title", "text", "priority"), notify.message(r)))} for r in recs]
    first = sorted(said, key=lambda m: order.get(m["priority"], 2))[:LISTED]              # stable: by time within a priority
    return {"ts": recs[-1].get("ts"), "event": "notify.late", "count": len(recs), "since": recs[0].get("ts"), "messages": first}


def again(ctx, instance: str | None, redact, log, force: bool = False, at: float | None = None) -> int:
    """Sends what Bridge left and what waits; how many of these arrived. Three looks at the file system while nothing does."""
    now = time.time() if at is None else at
    for rec in _from_bridge(ctx) if _root() else []:
        tell(ctx, rec, instance, redact, log)
    if not _root() or not ((ctx.state / WAY).exists() or (ctx.state / UNSENT).exists()):
        return 0
    conf, way, lines = ctx.notify_conf(), _way(ctx), _lines(ctx)
    if conf.get("notify_url") and not force and clock.within(way.get("last"), _pause(int(way.get("tries") or 0)), now):
        return 0
    recs = [(x, r) for x in lines if (r := _rec(x)) and not clock.epoch(r.get("ts") or "") is None
            and now - clock.epoch(r["ts"]) < KEPT_S]
    out, why, arrived = set(lines) - {x for x, _ in recs}, "", 0             # out: gone from the file whatever comes (too old, no message)
    groups = [([x], {**r, "late": True}) for x, r in recs] if len(recs) <= SINGLY else [([x for x, _ in recs], _as_one([r for _, r in recs]))]
    for wrote, rec in groups if conf.get("notify_url") else []:
        try:
            notify.send(conf, rec, instance, redact)
        except Exception as e:                       # noqa: BLE001 - whatever the address does, the watchdog goes on
            why = redact(str(e))
            if getattr(e, "code", None) not in NOT_THIS_ONE:
                break
            log("warn", "notification refused by its address, and dropped", about=rec["event"], error=why[:200])
            why = ""
        else:
            arrived += len(wrote)
        out |= set(wrote)
    with contextlib.suppress(OSError):
        if why:
            _failed(ctx, why, "", now)
        with safefs.dir_lock(ctx.state / LOCK):
            left = [x for x in _lines(ctx) if x not in out] if conf.get("notify_url") else []       # switched off: nobody waits for them
            if left:
                safefs.replace_in_dir(ctx.state / UNSENT, "\n".join(left) + "\n")
            else:
                (ctx.state / UNSENT).unlink(missing_ok=True)
        if not why and not left:
            (ctx.state / WAY).unlink(missing_ok=True)
    if arrived:
        ctx.event("notify.delivered_late", count=arrived, since=way.get("since"))
    return arrived


def waiting(ctx) -> dict | None:
    """For `pctl notify` and the doctor; None while everything arrives."""
    way = _way(ctx)
    return {"count": len(_lines(ctx)), "since": way.get("since"), "tries": way.get("tries"), "error": way.get("error")} if way else None


def findings(p, ctx) -> list[dict]:
    way = _way(ctx)
    if not way or int(way.get("tries") or 0) < 2 or clock.within(way.get("t"), SILENT_S, p.now()):
        return []
    recs = [r for x in _lines(ctx) if (r := _rec(x))]
    newest = [f"{r.get('ts')} {': '.join(notify.message(r)[:2])}"[:300] for r in recs[-3:]]
    address = notify.shown(ctx.notify_conf().get("notify_url") or "") or "the address"
    return [{**issues.finding("high", "Notifications do not reach you",
                              [f"{address} has taken none since {way.get('since')}: {way.get('error')}",
                               f"{len(recs)} wait and are sent when it answers" + ("; the last:" if newest else ""), *newest],
                              [{"text": "the address is wrong or was deleted, its service is down, or this server has no way out", "confidence": "medium"}],
                              [issues.act("pctl notify --test", "safe", "what the address answers now"),
                               issues.act("sudo pctl notify --set https://...", "safe", "another address; what waits goes there")]),
             "unheard": True}]                       # alert_findings: a message about it would only wait with the others
