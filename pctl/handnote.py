"""The word of a planned hand-over (`pctl standby hand-over`, handover.py; docs/standby.md, "A planned move"): what the old server
writes of it, and what the new one reads.

After a crash the server that takes over can only infer that the other one is down, and it holds what arrived last. In a planned
move the old server says it: that nothing runs there any more, that its last copy is whole, and how far each database was. This
word travels in the heartbeat (`handed_over`), so it arrives as one piece and after everything it speaks of.

    {"id", "at", "databases": {name: {"until": a position of its log, "system", "timeline"}},
     "volumes": {name: its labels},     copied for this move alone, below `handed/` (what a takeover after a crash must not use)
     "tunnel": this server's connection to its tunnel is closed}

The old server's own record of it lies beside its fence (root's directory, never in the state that travels):

    stopping    its apps and stores are being stopped and the last copy is on its way. The other server knows nothing of it
    handed      the word is given: that server may take over from now on, whatever this one sees of it
    back        it is taken back: no heartbeat carries it any more
    taken       the other server answered that it took over
"""
from __future__ import annotations

import re
import time
from pathlib import Path

import safefs

RECORD = "handover.json"
FOLDER = "handed"                       # below the standby's incoming folder: handed/volumes/NAME
GIVEN = ("handed", "taken")             # every heartbeat says it, in these states
ID = re.compile(r"[0-9a-f]{16}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}")
LSN = re.compile(r"([0-9A-F]{1,8})/([0-9A-F]{1,8})")


def record(home: Path) -> dict | None:
    """The old server's record; {"state": "unreadable"} when it is there and says nothing: then nothing is known, and nothing starts."""
    try:
        got = safefs.load_json(home / RECORD)
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        got = None
    return got if isinstance(got, dict) and got.get("state") in ("stopping", "handed", "back", "taken") else {"state": "unreadable"}


def word(home: Path) -> dict | None:
    """What the next heartbeat says of it: nothing before all is copied, and nothing once it is taken back."""
    got = record(home) or {}
    return got.get("word") if got.get("state") in GIVEN else None


def given(heartbeat: dict | None) -> dict | None:
    """The word as the new server reads it. One that is not whole is none: a takeover then waits and asks as after a crash."""
    w = (heartbeat or {}).get("handed_over")
    if not isinstance(w, dict) or not ID.fullmatch(str(w.get("id") or "")):
        return None
    dbs, vols = w.get("databases"), w.get("volumes")
    if not isinstance(dbs, dict) or not isinstance(vols, dict) or not all(NAME.fullmatch(str(n)) for n in [*dbs, *vols]):
        return None
    if not all(isinstance(d, dict) and position(d.get("until")) is not None for d in dbs.values()) or not all(isinstance(v, dict) for v in vols.values()):
        return None
    return w


def position(lsn: object) -> int | None:
    """A position in PostgreSQL's log as a number; None: it is none."""
    m = LSN.fullmatch(str(lsn or ""))
    return (int(m[1], 16) << 32) + int(m[2], 16) if m else None


def short_of(want: dict, engine: dict) -> str | None:
    """Why this engine (standby.replay) does not hold all that the old server had committed; None: it does."""
    need, has = position(want.get("until")), position(engine.get("lsn"))
    if want.get("system") and engine.get("system") and want["system"] != engine["system"]:
        return f"it follows another database (system {engine['system']}) than the one that was handed over ({want['system']})"
    if has is None:
        return f"it does not say how far it is; the old server wrote until {want.get('until')}"
    return None if has >= need else f"it stands at {engine['lsn']}, and the old server wrote until {want['until']}"


def owners(w: dict | None) -> set[str]:
    """The services whose data came whole with a hand-over."""
    return {str(v["paas.service-name"]) for v in (w or {}).get("volumes", {}).values() if v.get("paas.service-name")}


def missing(w: dict, folder: Path) -> list[str]:
    """The volumes the word speaks of that are not here."""
    return sorted(n for n in w["volumes"] if not (folder / FOLDER / "volumes" / n).is_dir())


def wait(read, limit: float, every: float = 1.0, now=time.monotonic, sleep=time.sleep) -> dict | None:
    """The word, once `read()` (the heartbeat) has it; None when `limit` seconds went by without."""
    end = now() + limit
    while (w := given(read())) is None:
        if now() >= end:
            return None
        sleep(every)
    return w
