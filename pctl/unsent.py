"""Notifications that did not arrive. A message was tried once, in the second of the event, and that is when an address on
the internet is least likely to answer: "the tunnel is down", "unreachable from outside" and "Docker does not answer" come
with a broken network. What was lost was lost for good (a failed deploy is told once, a finding once a day), and an address
that takes nothing any more, such as a webhook somebody deleted, was a line in the journal.

Now a message that fails waits here. The watchdog sends it again until the address answers, with the time it is from; more
than SINGLY of them arrive as one. While nothing gets through, the doctor and `pctl notify` say so: the only other way to
its owner that the server has.

Each of the two addresses has a queue and a record of its own, so each gets once what it did not take: the second has a
message within the moment the first refuses it, and the first has it when it is back.

"Not taken" and "no answer" are different things. A relay that sends the mail and answers after the time was up has the
message; sent again every minute it would fill a mailbox. So such a one is sent again further and further apart (APART),
says that it may be a repetition, carries the same id every time, and is given up after the last."""
from __future__ import annotations

import contextlib
import hashlib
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
FILES = ((UNSENT, WAY), ("notify-unsent-2.jsonl", "notify-way-2.json"))       # the first address, the second
MAX_BYTES, KEPT_S = 256 << 10, 7 * clock.DAY
SINGLY, LISTED = 3, 25
SILENT_S = 600                                        # a receiver that starts again is not worth a finding
APART = (50, 590, 3590, 6 * 3600, clock.DAY)          # after the first, second ... time without an answer; then it is given up
PASS_S = 20                                           # begins nothing new after this long: the watchdog has apps to look after
BOX, BOX_MAX = "notices", 50                          # what Bridge has to say: a file each, in a directory it can write to
# only these, and only a name with each: a Bridge that was taken over cannot make root send its owner advice of its own
FROM_BRIDGE = ("console.signin_closed", "mcp.code_reuse", "mcp.refresh_reuse", "mcp.granted", "user.joined", "user.reset_done",
               "user.passkey_added", "user.password_changed")
NAMES = ("ts", "event", "client", "email", "role")
NOT_THIS_ONE = (400, 405, 406, 413, 415, 422)         # the address answers, and will never take this message


def _root() -> bool:
    return os.geteuid() == 0 and os.environ.get("PAAS_SANDBOXED") != "1"     # Bridge reads these files; root's runs write them


def _way(ctx, n: int = 0) -> dict:
    with contextlib.suppress(OSError, ValueError):
        got = safefs.load_json(ctx.state / FILES[n][1])
        return got if isinstance(got, dict) else {}
    return {}


def _lines(ctx, n: int = 0) -> list[str]:
    with contextlib.suppress(OSError):
        return [x for x in safefs.read_text(ctx.state / FILES[n][0], "replace", 2 * MAX_BYTES).splitlines() if x.strip()]
    return []


def _rec(line: str) -> dict:
    with contextlib.suppress(ValueError, RecursionError):
        rec = json.loads(line)
        return rec if isinstance(rec, dict) and notify.wanted(str(rec.get("event"))) else {}
    return {}


def _handed(rec: dict) -> tuple[int, float]:
    """How often it was handed over without an answer, and when last."""
    try:
        times, at = rec["_handed"]
        return max(0, int(times)), float(at)
    except (KeyError, TypeError, ValueError):
        return 0, 0.0


def _due(rec: dict, now: float) -> bool:
    times, at = _handed(rec)
    return not times or not clock.within(at, APART[min(times, len(APART)) - 1], now)


def _failed(ctx, n: int, why: str, since: str, at: float) -> None:
    was = _way(ctx, n)
    safefs.replace_in_dir(ctx.state / FILES[n][1], json.dumps({"since": was.get("since") or since, "t": was.get("t") or at, "last": at,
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
    """An event of now: to the first address, and to the second where that one did not take it. What an address did not take waits
    for it. Never raises: a deploy goes on whatever became of the message about it."""
    if os.environ.get("PAAS_SANDBOXED") == "1" and rec["event"] in FROM_BRIDGE or not notify.wanted(rec["event"]) or rec["event"] == "notify.test":
        return _leave(ctx, rec) if rec["event"] in FROM_BRIDGE else None
    rec, first = {**rec, "id": secrets.token_hex(16)}, {}                       # two events of one second may read the same
    try:
        to = notify.addresses(ctx.notify_conf())
    except Exception as e:  # noqa: BLE001 - nor must settings that cannot be read
        log("warn", "notify failed", error=str(e)[:200])
        return _lost(ctx, 0, rec, e, redact)
    for n, conf in to:
        try:
            notify.send(conf, {**rec, **first}, instance, redact)
        except Exception as e:  # noqa: BLE001 - alerting must never break deploys
            first = first or {"instead_of": notify.shown(conf["notify_url"])}
            log("warn", "notify failed", error=str(e)[:200])
            _lost(ctx, n, rec, e, redact)
        else:
            if _root() and (way := _way(ctx, n)):          # the address answers again: the next pass need not wait
                with contextlib.suppress(OSError):
                    safefs.replace_in_dir(ctx.state / FILES[n][1], json.dumps({**way, "last": 0}))
            return


def _lost(ctx, n: int, rec: dict, why: Exception, redact) -> None:
    if _root():
        now = time.time()
        line = redact(json.dumps({**rec, **({"_handed": [1, now]} if notify.unanswered(why) else {})}, default=str))
        with contextlib.suppress(OSError):
            with safefs.dir_lock(ctx.state / LOCK):
                have = _lines(ctx, n)
                while have and sum(map(len, have)) + len(line) > MAX_BYTES:
                    have.pop(0)                           # the newest say more of what is so now
                safefs.replace_in_dir(ctx.state / FILES[n][0], "\n".join([*have, line]) + "\n")
            _failed(ctx, n, redact(str(why)), str(rec.get("ts")), now)


def _pause(tries: int) -> int:
    return 50 if tries <= 10 else 600 - 10                # every pass of the watchdog at first, then every tenth


def _as_one(recs: list[dict]) -> dict:
    order = {"urgent": 0, "high": 1, "default": 2, "low": 3}
    said = [{"ts": r.get("ts"), "event": r["event"], **dict(zip(("title", "text", "priority"), notify.message(r)))} for r in recs]
    first = sorted(said, key=lambda m: order.get(m["priority"], 2))[:LISTED]              # stable: by time within a priority
    return {"ts": recs[-1].get("ts"), "event": "notify.late", "id": _ident({"of": [_late(r)["id"] for r in recs]}), "count": len(recs), "since": recs[0].get("ts"), "messages": first}


def again(ctx, instance: str | None, redact, log, force: bool = False, at: float | None = None) -> int:
    """Sends what Bridge left and what waits; how many of these arrived. A few looks at the file system while nothing does."""
    now, until = time.time() if at is None else at, time.monotonic() + PASS_S
    for rec in _from_bridge(ctx) if _root() else []:
        tell(ctx, rec, instance, redact, log)
    if not _root() or not any((ctx.state / f).exists() for both in FILES for f in both):
        return 0
    to, arrived, since = dict(notify.addresses(ctx.notify_conf())), 0, []
    for n in range(len(FILES)):
        if way := _way(ctx, n):
            since.append(str(way.get("since")))
        arrived += _again(ctx, n, to.get(n) or {}, instance, redact, log, force, now, until)
    if arrived:
        ctx.event("notify.delivered_late", count=arrived, since=min(since, default=None))
    return arrived


def _again(ctx, n: int, conf: dict, instance: str | None, redact, log, force: bool, now: float, until: float) -> int:
    """What one address has not taken."""
    way, lines = _way(ctx, n), _lines(ctx, n)
    if conf and not force and clock.within(way.get("last"), _pause(int(way.get("tries") or 0)), now):
        return 0
    recs = [(x, r) for x in lines if (r := _rec(x)) and not clock.epoch(r.get("ts") or "") is None
            and now - clock.epoch(r["ts"]) < KEPT_S]
    out, why, arrived = set(lines) - {x for x, _ in recs}, "", 0             # out: gone from the file whatever comes (too old, no message)
    due, handed = [(x, r) for x, r in recs if force or _due(r, now)], {}
    if conf and recs and not due and not out:
        return 0
    groups = [([(x, r)], _late(r)) for x, r in due] if len(due) <= SINGLY else [(due, _as_one([r for _, r in due]))]
    for wrote, rec in groups if conf else []:
        if time.monotonic() > until:
            break
        try:
            notify.send(conf, rec, instance, redact, notify.UNHURRIED_S)
        except Exception as e:                       # noqa: BLE001 - whatever the address does, the watchdog goes on
            why = redact(str(e))
            if notify.unanswered(e):                 # it may have them: not again before their time
                handed = {x: {**r, "_handed": [_handed(r)[0] + 1, now]} for x, r in wrote}
                break
            if getattr(e, "code", None) not in NOT_THIS_ONE:
                break
            log("warn", "notification refused by its address, and dropped", about=rec["event"], error=why[:200])
            why = ""
        else:
            arrived += len(wrote)
        out |= {x for x, _ in wrote}
    ended = {x for x, r in handed.items() if _handed(r)[0] > len(APART)}
    with contextlib.suppress(OSError):
        if why:
            _failed(ctx, n, why, "", now)
        with safefs.dir_lock(ctx.state / LOCK):
            left = [json.dumps(handed[x], default=str) if x in handed else x for x in _lines(ctx, n) if x not in out | ended] \
                if conf else []                      # switched off: nobody waits for them
            if left:
                safefs.replace_in_dir(ctx.state / FILES[n][0], "\n".join(left) + "\n")
            else:
                (ctx.state / FILES[n][0]).unlink(missing_ok=True)
        if not why and not left:
            (ctx.state / FILES[n][1]).unlink(missing_ok=True)
    if ended:
        ctx.event("notify.given_up", count=len(ended), address=notify.shown(conf["notify_url"]), times=len(APART) + 1,
                  why="the address took it every time and never answered")
    return arrived


def _ident(what: dict) -> str:
    """The same for one message however often it is sent; for those that have no id of their own."""
    return hashlib.sha256(json.dumps(what, sort_keys=True, default=str).encode()).hexdigest()[:32]


def _late(rec: dict) -> dict:
    said = {k: v for k, v in rec.items() if k != "_handed"}
    return {"id": _ident(said), **said, "late": True, **({"perhaps": True} if _handed(rec)[0] else {})}      # no id: kept by 0.27


def waiting(ctx, n: int = 0) -> dict | None:
    """For `pctl notify` and the doctor; None while everything arrives."""
    way = _way(ctx, n)
    return {"count": len(_lines(ctx, n)), "since": way.get("since"), "tries": way.get("tries"), "error": way.get("error")} if way else None


def _served_here(p, ctx) -> set[str]:
    with contextlib.suppress(OSError, ValueError, KeyError, AttributeError, p.PctlError):
        return {str(h).lower() for r in p.routes_from_state(ctx).values() for h in r.get("hosts") or []}
    return set()


def findings(p, ctx) -> list[dict]:
    conf = ctx.notify_conf()
    to, silent = dict(notify.addresses(conf)), {}
    for n in range(len(FILES)):
        way = _way(ctx, n)
        if (n in to or not n) and way and int(way.get("tries") or 0) >= 2 and not clock.within(way.get("t"), SILENT_S, p.now()):
            silent[n] = way
    return [*_silent(ctx, to, silent), *_one_fate(ctx, conf, _served_here(p, ctx) if to else set())]


def _silent(ctx, to: dict, silent: dict) -> list[dict]:
    if not silent:
        return []
    said, all_of_them = [], len(silent) >= len(to)
    for n, way in silent.items():
        recs = [r for x in _lines(ctx, n) if (r := _rec(x))]
        newest = [f"{r.get('ts')} {': '.join(notify.message(r)[:2])}"[:300] for r in recs[-3:]]
        address = notify.shown((to.get(n) or {}).get("notify_url") or "") or "the address"
        said += [f"{address} has taken none since {way.get('since')}: {way.get('error')}",
                 f"{len(recs)} wait and are sent when it answers" + ("; the last:" if newest else ""), *newest]
    b, again = ("the first", "sudo pctl notify --set https://...") if 0 in silent else ("the second", "sudo pctl notify --second https://...")
    return [{**issues.finding("high", "Notifications do not reach you" if all_of_them else f"One of your two notification addresses takes nothing: {b}",
                              said,
                              [{"text": "the address is wrong or was deleted, its service is down, or this server has no way out" if all_of_them else
                                        "the address is wrong or was deleted, or its service is down: the other one answers", "confidence": "medium"}],
                              [issues.act("pctl notify --test", "safe", "what the address answers now"),
                               issues.act(again, "safe", "another address; what waits goes there")]),
             **({"unheard": True} if all_of_them else {})}]     # alert_findings: a message about it would only wait with the others


def _one_fate(ctx, conf: dict, here: set[str]) -> list[dict]:
    """An address that goes away together with what it is to report, or two that go away together."""
    fate, two = notify.one_fate(conf, here), bool(conf.get("second"))
    names = " and ".join(notify.shown(c["notify_url"]) for _, c in notify.addresses(conf))
    if fate == "here" and not ctx.p.get("alive_url"):
        return [issues.finding("medium" if two else "low", "Nobody hears of it when this server is down",
                               [f"{names}: served by this server itself, which is what messages are about",
                                "and no service elsewhere is called while it is well (pctl notify --alive)"],
                               [{"text": "a receiver on the server it watches goes down with it", "confidence": "high"}],
                               [issues.act("sudo pctl notify --second https://ntfy.sh/<topic>", "safe", "an address that lives elsewhere"),
                                issues.act("sudo pctl notify --alive https://...", "safe", "a service elsewhere that notices the silence")])]
    if fate == "host":
        return [issues.finding("low", "Both notification addresses are on one machine", [f"{names}: when it is away, both are"],
                               [{"text": "the second one helps against a wrong topic, not against a service that is down", "confidence": "high"}],
                               [issues.act("sudo pctl notify --second https://...", "safe", "an address at another service")])]
    return []
