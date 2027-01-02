"""What a scheduled job may not do again: the rule behind "one at a time, each slot once" (docs/jobs.md, "Evidence").

A job's history is a record for people: it is cut back when it grows, a full disk tears its last line, and an older release
wrote it. Up to 0.27 it was also the only memory of which slot had run and which run was still open, looked up in its newest
200 lines: after 200 skipped slots, or a hundred runs with much output, a run that still worked and a slot that had run were
forgotten, and the job started a second time (J-01, J-02 of the review of 0.27.0). What decides is now kept by itself, small and whole:

  open    runs whose start is on record and whose end is not, until the end is proven or a person says it
  spans   slots (minutes since 1970) that a run was started for, as ranges; the oldest are merged when there are too many, so
          a slot between two old ones counts as used: what cannot be told is never run a second time
  floor   every slot up to this minute counts as used: this server's records do not reach further back, or it was made from
          a copy of another server, which may have run them
  tries   slots whose runs are proven never to have started: they may be tried again, so often and so long
  last    the slot of the newest record
  host    the server that keeps this state

This module imports nothing of the platform and works on facts; jobs.py reads and writes the file."""
from __future__ import annotations

import contextlib
import datetime as dt
import json
import re

VERSION = 1
SPANS_MAX = 512                  # ranges kept exactly; a job that runs every quarter of an hour fills them in five days
TRIES_MAX = 20                   # slots that wait for another try; only the newest is tried
OPEN_MAX = 64
RETRY_AFTER = (1, 5, 15, 30)     # minutes from a try that never started to the next one
RETRY_MAX = len(RETRY_AFTER) + 1 # tries of a slot whose runs never started, counting the first
RETRY_WINDOW = 60                # minutes: a slot older than this is not tried again
RAN = ("ok", "failed", "timeout", "interrupted", "uncertain")
FINAL = (*RAN, "not_started")
RUNS = ("started", *FINAL)
KEPT = ("run", "slot", "trigger", "release", "container", "ts", "unknown", "adopted")
RUN_RE = re.compile(r"[0-9a-f]{8}")
MINUTES = range(-1, 1 << 32)


class Damaged(ValueError):
    """The state is there and is not one this module wrote."""


def new() -> dict:
    return {"v": VERSION, "host": None, "floor": -1, "spans": [], "tries": {}, "last": None, "open": {}}


def minute_of(ts) -> int | None:
    with contextlib.suppress(ValueError, TypeError, OverflowError):
        return int(dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp() // 60)
    return None


def _minute(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v in MINUTES


def parse(raw: bytes | str) -> dict:
    """The state in a file, every field of it checked: half a state would let a slot run again."""
    try:
        st = json.loads(raw)
    except (ValueError, RecursionError) as e:
        raise Damaged(f"it is no JSON ({type(e).__name__})") from None
    if not isinstance(st, dict) or st.get("v") != VERSION or not new().keys() <= st.keys():
        raise Damaged("it is not of a version this release knows")
    spans, tries, runs = st.get("spans"), st.get("tries"), st.get("open")
    ok = (_minute(st.get("floor")) and (st.get("last") is None or _minute(st["last"])) and (st.get("host") is None or isinstance(st["host"], str))
          and isinstance(spans, list) and all(isinstance(s, list) and len(s) == 2 and _minute(s[0]) and _minute(s[1]) and s[0] <= s[1] for s in spans)
          and all(a[1] < b[0] for a, b in zip(spans, spans[1:]))
          and isinstance(tries, dict) and all(k.isdecimal() and isinstance(t, dict) and isinstance(t.get("ids"), list) and t["ids"]
                                              and all(isinstance(i, str) for i in t["ids"]) and _minute(t.get("first")) and _minute(t.get("at"))
                                              for k, t in tries.items())
          and isinstance(runs, dict) and all(RUN_RE.fullmatch(k) and isinstance(r, dict) and r.get("run") == k for k, r in runs.items()))
    if not ok:
        raise Damaged("a field is missing or is not what it should be")
    return {k: st[k] for k in new()}


def dump(st: dict) -> str:
    return json.dumps(st, sort_keys=True, separators=(",", ":")) + "\n"


# ---------------------------------------------------------------------------------------------- slots
def used(st: dict, slot: int) -> bool:
    """A run may not be started for this slot any more."""
    return slot <= st["floor"] or any(a <= slot <= b for a, b in st["spans"])


def _use(st: dict, slot: int) -> None:
    if used(st, slot):
        return
    out: list[list[int]] = []
    for a, b in sorted([*st["spans"], [slot, slot]]):
        if out and a <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    while len(out) > SPANS_MAX:
        out[:2] = [[out[0][0], out[1][1]]]
    st["spans"] = out


def _give_back(st: dict, slot: int) -> None:
    out = []
    for a, b in st["spans"]:
        out += [[a, b]] if not a <= slot <= b else [s for s in ([a, slot - 1], [slot + 1, b]) if s[0] <= s[1]]
    st["spans"] = out


def raise_floor(st: dict, minute: int) -> None:
    """Nothing up to this minute is started again by itself, tries that wait included."""
    st["floor"] = max(st["floor"], minute)
    st["spans"] = [[max(a, st["floor"] + 1), b] for a, b in st["spans"] if b > st["floor"]]
    st["tries"] = {k: t for k, t in st["tries"].items() if int(k) > st["floor"]}


# ---------------------------------------------------------------------------------------------- records
def fold(st: dict, rec: dict) -> None:
    """One record of the job's history taken into its state. The same record may come again."""
    result, run = rec.get("result"), rec.get("run")
    slot, at = minute_of(rec.get("slot")) if rec.get("slot") else None, minute_of(rec.get("ts"))
    if result == "retrying" and str(slot) in st["tries"] and at is not None:
        st["tries"][str(slot)]["at"] = max(at, st["tries"][str(slot)]["at"])
    if result not in RUNS:
        return
    if slot is not None:
        st["last"] = slot
    if result == "started":
        if isinstance(run, str) and RUN_RE.fullmatch(run):
            st["open"][run] = {k: rec[k] for k in KEPT if rec.get(k) is not None}
            while len(st["open"]) > OPEN_MAX:
                st["open"].pop(next(iter(st["open"])))
        if slot is not None:
            _use(st, slot)
        return
    mine = st["open"].pop(run, None) if isinstance(run, str) else None
    if slot is None:
        return
    if result != "not_started":
        st["tries"].pop(str(slot), None)
        _use(st, slot)
        return
    if mine is not None:                          # the slot was taken by this run alone, which never started
        _give_back(st, slot)
    if not used(st, slot):
        _tried(st, slot, str(run or rec.get("ts")), at if at is not None else slot)


def _tried(st: dict, slot: int, what: str, at: int) -> None:
    t = st["tries"].setdefault(str(slot), {"ids": [], "first": at, "at": at})
    if what not in t["ids"]:
        t["ids"].append(what)
    t["at"] = max(t["at"], at)
    if len(t["ids"]) >= RETRY_MAX:
        st["tries"].pop(str(slot))
        _use(st, slot)
    for k in sorted(st["tries"], key=int)[:-TRIES_MAX]:
        st["tries"].pop(k)
        _use(st, int(k))


def undo(st: dict, run: str) -> None:
    """A start that could not be recorded everywhere, so nothing was run: its slot is free again."""
    if (r := st["open"].pop(run, None)) and r.get("slot") and (slot := minute_of(r["slot"])) is not None:
        _give_back(st, slot)


def replay(lines: list[str], now: int, alone: bool = False) -> tuple[dict, set[str]]:
    """(the state a history leads to, the runs it has an outcome of). `alone`: there is no other word on this job, for its state was not kept yet
    (0.27 and before) or is lost. A history that may have been cut back does not say what it no longer holds, so every slot up to its
    newest record (or up to now, when that one cannot be read) counts as used then, but those it says never started."""
    st, ended, torn, newest = new(), set(), False, -1
    for line in lines:
        if not line.strip():
            continue
        rec = None
        with contextlib.suppress(ValueError, RecursionError):
            rec = json.loads(line)
        if not isinstance(rec, dict):
            torn = True
            continue
        fold(st, rec)
        if rec.get("result") in FINAL and isinstance(rec.get("run"), str):
            ended.add(rec["run"])
        torn = False
        stamps = (minute_of(rec.get("slot")) if rec.get("slot") else None, minute_of(rec.get("ts")))
        newest = max([newest, *(m for m in stamps if m is not None and m <= now)])       # of a clock that was ahead only what it names counts
    if alone and (newest := max(newest, now) if torn else newest) >= 0:
        waits, st["spans"] = [int(k) for k in st["tries"]], [[a, b] for a, b in st["spans"] if b > newest]
        st["spans"].insert(0, [0, max([newest, *(b for a, b in st["spans"] if a <= newest + 1)])])
        st["spans"][1:] = [s for s in st["spans"][1:] if s[0] > st["spans"][0][1] + 1]
        for slot in waits:
            _give_back(st, slot)
    return st, ended


def merge(st: dict, other: dict, ended: set[str]) -> dict:
    """The kept state with what its history says besides: records an older release wrote after a way back to it. What either calls used is used."""
    out = json.loads(json.dumps(st))
    for a, b in other["spans"]:
        out["spans"].append([max(a, out["floor"] + 1), b])
    spans, out["spans"] = sorted(s for s in out["spans"] if s[0] <= s[1]), []
    for a, b in spans:
        if out["spans"] and a <= out["spans"][-1][1] + 1:
            out["spans"][-1][1] = max(out["spans"][-1][1], b)
        else:
            out["spans"].append([a, b])
    while len(out["spans"]) > SPANS_MAX:
        out["spans"][:2] = [[out["spans"][0][0], out["spans"][1][1]]]
    out["open"] = {**{k: r for k, r in out["open"].items() if k not in ended}, **{k: r for k, r in other["open"].items() if k not in out["open"]}}
    for k, t in other["tries"].items():
        for i in t["ids"]:
            if not used(out, int(k)):
                _tried(out, int(k), i, t["at"])
    out["tries"] = {k: t for k, t in out["tries"].items() if not used(out, int(k))}
    out["last"] = other["last"] if other["last"] is not None else out["last"]
    return out


def retry(st: dict, minute: int) -> int | None:
    """The newest slot, when it may be tried again now: every run of it never started, fewer than RETRY_MAX tries, RETRY_AFTER the last of
    them, within RETRY_WINDOW of its time or of the first try. A slot whose run began is never tried again."""
    slot, t = st["last"], st["tries"].get(str(st["last"]))
    if t is None or used(st, slot) or any(minute_of(r.get("slot")) == slot for r in st["open"].values() if r.get("slot")):
        return None
    if 0 <= minute - t["at"] < RETRY_AFTER[len(t["ids"]) - 1]:
        return None
    since = t["first"] if slot < t["first"] <= minute else slot              # a slot that was caught up later has its hour from then
    return slot if 0 <= minute - since <= RETRY_WINDOW else None
