"""What a takeover brings of each store, from where, and how old it is: said by the plan before it, by the result after it and
by the status meanwhile. "At most about two minutes of writes" is true of a database whose log is replayed here, and of
nothing else: a volume is a copy of up to a quarter of an hour ago, a database without point-in-time recovery comes from
last night's backup, and a volume no backup takes comes up empty.

    rows(...)      one row for each store: {"store", "kind", "way", "as_of", "age", "said"}
    line(row)      the row as a sentence

`way`: replayed (a database that follows the log), copied (files), backup (only a backup has it), nothing (it stays behind).
`as_of` is when what is here was last taken from the primary, None when that is not known. The rows judge nothing."""
from __future__ import annotations

import datetime as dt
import re

from clock import epoch

LEFT = re.compile(r"^(\S+): the volume (\S+) is (.*)$")          # standbycare.facts

WAYS = ("replayed", "copied", "backup", "nothing")


def stamp(at: float | None) -> str | None:
    """A time of this server's clock as the other records write it."""
    return dt.datetime.fromtimestamp(float(at), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if at else None


def ago(seconds: float | None) -> str:
    if seconds is None:
        return "nobody knows how old"
    s = max(0, round(seconds))
    return f"{s} s old" if s < 120 else f"{s // 60} min old" if s < 7200 else f"{s // 3600} h old" if s < 172800 else f"{s // 86400} days old"


def taken(streams: dict, name: str) -> str | None:
    """When the primary last copied this stream whole. A copy that failed says when it failed: that is no copy; a primary before
    0.28 did not send when the last good one was."""
    s = streams.get(name) or {}
    return s.get("good") or (s.get("ts") if s.get("ok") else None)


def _row(store: str, kind: str, way: str, as_of: str | None, now: float, said: str, **more) -> dict:
    at = epoch(as_of) if as_of else None
    return {"store": store, "kind": kind, "way": way, "as_of": as_of, "age": None if at is None else max(0, round(now - at)), "said": said, **more}


ALL = "all of it: nothing was written there any more when it was copied"


def rows(services: dict, volumes: list[str], hb: dict | None, backups: dict, left: list[str], stream_of, now: float, handed: dict | None = None) -> list[dict]:
    """`services`: standby_status()["services"]; `volumes`: what lies here, by name or by path; `backups`: {database that only a
    backup has: when its last backup was made, or None}; `left`: the sentences on what is not copied; `stream_of(volume)`; `handed`: the word
    of a planned hand-over (handnote.py): the old server had stopped before its last copy."""
    streams, out = (hb or {}).get("streams") or {}, []
    for name, r in sorted(services.items()):
        at = taken(streams, f"wal/{name}")
        out.append(_row(name, "database", "replayed", at, now, ALL if handed else "what was written after that is only on the primary",
                        last_write=r.get("replayed_until"), follows=r.get("in_recovery") is True and not r.get("strays")))
    for v in volumes:
        out.append(_row(v, "files", "copied", taken(streams, stream_of(v)), now, ALL if handed else "files changed after that are only on the primary"))
    for v in sorted((handed or {}).get("volumes") or {}):
        out.append(_row(v, "files", "copied", handed.get("at"), now, ALL))
    for name, at in sorted(backups.items()):
        out.append(_row(name, "database", "backup", at, now, f"not kept warm: pctl service restore {name} after the takeover brings its last backup"
                        if at else "not kept warm, and no backup of it is known here: it comes up empty"))
    for x in left:
        m = LEFT.match(x)
        out.append(_row(m[2] if m else x.partition(":")[0], "files", "nothing", None, now, f"of {m[1]}, {m[3]}" if m else x))
    return out


def line(r: dict) -> str:
    if r["way"] == "nothing":
        return f"{r['store']}: it comes up EMPTY ({r['said']})"
    how = {"replayed": "its log is replayed here", "copied": "a copy", "backup": "from its backup"}[r["way"]]
    when = f"as of {r['as_of']} ({ago(r['age'])})" if r["as_of"] else "taken at a time nobody recorded"
    more = f"; its last write here {r['last_write']}" if r.get("last_write") else ""
    if r.get("files") is not None:
        more += f"; {r['files']} files" if r["files"] else "; EMPTY: no file in it"
    return f"{r['store']}: {how}, {when}{more}. " + r["said"][0].upper() + r["said"][1:]
