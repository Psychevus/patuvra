"""What this server is in a pair of servers (docs/standby.md), for whatever asks before it does something: whether it waits to take over
from another one, how it says so, and what is not made on it then. It reads the copy's own files and needs nothing of the program
that makes and keeps the copy (standby.py, standbycare.py), so everything can ask it."""
from __future__ import annotations

import contextlib
import time
from pathlib import Path

import safefs
from words import plural

INCOMING = Path("/var/lib/paas-standby/incoming")          # what the primary ships lands here
ROLE = "standby/role.json"                                 # in the state tree, for Bridge: what root saw last (standbycare.role)
SILENT = 300                                               # the primary not heard from for this long is told to the owner


def journal_path(incoming: Path = INCOMING) -> Path:
    return incoming.parent / "promote.journal.json"


def stopped_path(incoming: Path = INCOMING) -> Path:
    """What is known of the last takeover that was asked for here and stopped before anything moved."""
    return incoming.parent / "promote.stopped.json"


def begun(j: dict | None) -> bool:
    """Something was moved, or the old primary was stopped for it: such a promotion is only ever finished. One whose journal has
    no step done was cut off before that, and is decided anew."""
    return bool(j) and bool(j.get("done") or j.get("unreadable") or j.get("status") != "running")


def promotion(incoming: Path = INCOMING) -> dict | None:
    """The promotion journal: None before any promote, status running (interrupted: run promote again, it resumes)
    or done. 0.20: a promotion that stopped half way left no record of how far it got; run again, it asked for
    recovering engines it had already removed, bumped the generation again and kept the shipped /etc/paas as "this
    server's own"."""
    with contextlib.suppress(FileNotFoundError, ValueError):
        j = safefs.load_json(journal_path(incoming))
        if isinstance(j, dict) and j.get("status") in ("running", "data-promoted", "done"):
            return j
    if journal_path(incoming).exists():
        return {"status": "running", "unreadable": True, "done": []}
    return None


def waiting(incoming: Path = INCOMING) -> bool:
    """This server is a standby that has not been asked to take over."""
    return incoming.is_dir() and promotion(incoming) is None


def in_short(st: dict, notified: bool, now: float | None = None) -> dict:
    """Of standby.standby_status, what the first pages of a server that waits say (steps, headline)."""
    hb = st.get("heartbeat") or {}
    return {"heard": round((time.time() if now is None else now) - hb["age"]) if hb else None, "release": hb.get("version"), "notified": notified,
            "ended": bool(hb.get("ended")),
            "databases": {n: {"follows": bool(s.get("in_recovery")) and not s.get("strays"), "until": s.get("replayed_until")} for n, s in st["services"].items()},
            "files": len(st["volumes"]), "not_covered": st["not_covered"]}


def _ago(s: dict, now: float | None) -> tuple[bool, str]:
    """(the primary is heard, when it was heard last)."""
    if not s.get("heard"):
        return False, "never"
    age = max(0, round((time.time() if now is None else now) - s["heard"]))
    return age < SILENT, plural(age, "second") + " ago" if age < 100 else plural(round(age / 60), "minute") + " ago" if age < 5400 else \
        plural(round(age / 3600), "hour") + " ago"


def headline(s: dict, now: float | None = None) -> str:
    hears, last = _ago(s, now)
    if s.get("ended"):
        return "The server this one waited for has ended the pair: pctl standby unpair."
    return "This server waits to take over from another one" + (
        f", and heard from it {last}." if hears else ". Nothing has arrived from it yet." if last == "never" else f". It heard from it last {last}.")


def steps(s: dict, now: float | None = None) -> list[dict]:
    """What a server that waits needs, in the form of the guide's steps (guide.py): there is nothing to set up on it."""
    (hears, last), dbs = _ago(s, now), s.get("databases") or {}
    still = sorted(n for n, d in dbs.items() if not d.get("follows"))
    return [
        {"id": "hears", "title": "It hears the server it waits for", "done": hears and not s.get("ended"),
         "detail": "that server has ended the pair" if s.get("ended") else "nothing has arrived yet" if last == "never" else
                   f"last heard {last} (release {s.get('release') or 'unknown'})",
         "next": ["sudo pctl standby unpair"] if s.get("ended") else [
             "sudo pctl standby ship --force    # on the other server: it names what fails",
             "pctl standby promote --plan       # here, if that server is down for good"]},
        {"id": "follows", "title": "Its copies follow", "done": hears and not still,
         "detail": "; ".join([f"{n} does not follow" for n in still] or [f"{n} follows, " + (f"up to the write of {d['until']}" if d.get("until") else "no write since its base backup")
                                                                                   for n, d in sorted(dbs.items())]
                             or ["no database is kept warm (that needs point-in-time recovery, on the other server)"])
                   + f"; {plural(s.get('files') or 0, 'volume or directory', 'volumes and directories')}",
         "next": ["sudo pctl standby warm            # says what is wrong"]},
        {"id": "notify", "title": "You hear about it when the other server is silent", "done": bool(s.get("notified")), "optional": True,
         "detail": "this server tells you itself" if s.get("notified") else "neither server has an address to tell",
         "next": ["sudo pctl notify --set https://ntfy.sh/<a long random topic>   # on the other server: this one learns it from there"]}]


def waits(p, ctx) -> bool:
    return bool((p.read_json(ctx.state / ROLE, {}) or {}).get("waiting") if p.in_broker() else waiting(INCOMING))


def not_here(p, ctx, what: str) -> str | None:
    """Why nothing of its own is made on a server that waits to take over; None on every other one."""
    if not waits(p, ctx):
        return None
    return (f"this server waits to take over from another one, and a takeover puts that one's {what} in the place of its own. Make it there: it "
            "comes here by itself. To use this server for itself: pctl standby unpair")
