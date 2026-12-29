"""A server's clock is wrong now and then: a machine that starts with a bad hardware clock runs its timers until a time
server corrects it, and somebody types `date -s`. What is written down meanwhile keeps the wrong time.

    within(then, seconds)     less than `seconds` ago. A time that lies ahead of now is not "a moment ago": up to 0.25 a
                              backup, an alert or a base backup of such an hour counted as fresh until real time had
                              caught up, for days or for years
    newest_first(...)         by time, what carries a time ahead of now last: it is not the newest
    utc(ts)                   as the platform writes it. restic notes a snapshot with its server's own offset: ...T15:59:04.349+03:30
    note(...)                 the minute's tick: did the clock jump forward, and has anything confirmed the new time?
    doubt(...)                why nothing may be deleted for its age now, or "" """
from __future__ import annotations

import contextlib
import datetime as dt
import time
from pathlib import Path

import safefs

SKEW = 300                    # seconds: two clocks of one record differ by this much without either being wrong
DAY = 86400
JUMP = DAY                    # a step forward of less than this makes nothing look old enough to go
BELIEVED = 3 * DAY            # a time no server confirms (a network without NTP) is believed after this long


# The seconds of a time, given as seconds or as ISO text; None: it is no time.
def epoch(ts) -> float | None:
    with contextlib.suppress(ValueError):
        return float(ts) if isinstance(ts, (int, float)) and not isinstance(ts, bool) else dt.datetime.fromisoformat(str(ts)).timestamp()


def utc(ts) -> str:
    t = epoch(ts)
    return str(ts) if t is None else dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ahead(ts, now: float | None = None) -> bool:
    t = epoch(ts)
    return t is not None and t > (time.time() if now is None else now) + SKEW


def age_h(ts, now: float | None = None) -> float | None:
    """Hours since `ts`; None: no time that can be read, or one that lies ahead. The caller says "never"."""
    now, t = time.time() if now is None else now, epoch(ts)
    return None if t is None or ahead(t, now) else (now - t) / 3600


def within(then, seconds: float, now: float | None = None) -> bool:
    return (t := epoch(then)) is not None and -SKEW <= (time.time() if now is None else now) - t < seconds


def newest_first(items, ts, now: float | None = None) -> list:
    """`ts(item)`: its time as ISO text, of whatever offset."""
    return sorted(items, key=lambda x: (not ahead(ts(x), now), epoch(ts(x)) or 0, str(ts(x))), reverse=True)


# ---------------------------------------------------------------------------------------------------- a step forward
def boot() -> dict:
    """This boot, and how many seconds old it is by the clock nobody can set."""
    try:
        return {"boot": safefs.read_text(Path("/proc/sys/kernel/random/boot_id")).strip(), "up": round(time.clock_gettime(time.CLOCK_BOOTTIME))}
    except (OSError, AttributeError):
        return {}


def synchronized(p) -> bool:
    """A time server has confirmed the clock (chrony, timesyncd, ntpd: the kernel's own flag)."""
    try:
        r = p.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], check=False, timeout=10)
    except Exception:  # noqa: BLE001 - no systemd, or it does not answer: then nothing has confirmed it
        return False
    return (r.stdout or "").strip() == "yes"


def _step(was: dict, now: float, here: dict) -> float:
    """How far the clock went forward since the record `was`, beyond the time that really passed. After a restart nobody
    can tell how long the server was off, so all of it counts."""
    last = was.get("minute")
    if not isinstance(last, int):
        return 0.0
    gone = now - last * 60
    same = here.get("boot") and here["boot"] == was.get("boot") and isinstance(was.get("up"), (int, float))
    return gone - (here["up"] - was["up"] if same else 0)


def note(p, was: dict, now: float, here: dict | None = None) -> dict:
    """What the tick writes down beside its minute: the boot, and {"ahead": {...}} while a step forward is not confirmed."""
    here = boot() if here is None else here
    held = was.get("ahead") if isinstance(was.get("ahead"), dict) else None
    if held and (ahead(held.get("ts"), now) or not within(held.get("ts"), BELIEVED, now) or synchronized(p)):
        held = None                                   # put back, long enough ago, or confirmed
    if not held and (step := _step(was, now, here)) > JUMP and not synchronized(p):
        held = {"ts": p.iso(now), "from": p.iso(was["minute"] * 60), "days": round(step / DAY, 1)}
    return {**here, **({"ahead": held} if held else {})}


def doubt(p, ctx, now: float | None = None) -> str:
    """Asked by whoever deletes what is old: backups, a database's archive, images, previews. A run that starts with the
    machine comes before the first tick, so the step is looked for here too."""
    now = p.now() if now is None else now
    was = p.read_json(ctx.state / "jobs" / "tick.json", {}) or {}
    held = note(p, was, now).get("ahead") if isinstance(was, dict) else None
    return (f"the clock went forward by {held['days']:g} days at {held['from']} and no time server has confirmed it: "
            "nothing is deleted for its age") if held else ""


def clock_is_new(p, held: dict) -> bool:
    """A server that was off for days has its time confirmed a minute after it started: not worth an alarm before that."""
    return within(held.get("ts"), 600, p.now())


def finding(p, tick: dict) -> list[dict]:
    import issues
    held = tick.get("ahead") if isinstance(tick, dict) else None
    if not isinstance(held, dict) or clock_is_new(p, held):
        return []
    return [issues.finding(
        "high", f"The server's clock went forward by {float(held.get('days') or 0):g} days and nothing confirms it",
        [f"from {held.get('from')} to {held.get('ts')}, more than the time that passed or than anybody knows of",
         "backups, archives, images and previews are not deleted for their age meanwhile (for three days at most)",
         "certificates, sign-in codes and the dates of new backups are wrong with it"],
        [{"text": "The server was off for that long, or its clock is wrong", "confidence": "medium"}],
        [issues.act("timedatectl status", "safe", "is this the right time, and is NTP active?"),
         issues.act("timedatectl set-ntp true", "changes-state", "let a time server set it")], subject="clock")]
