"""How many copies an app should run, from what was measured. Pure: no files, no Docker, no clock (ADR 0009). docs/replicas.md, "By itself".

A measure is what all copies together carry (`load`) and what one is meant to (`each`). Up goes as far as the measure asks at once, when two looks say
so; down goes to the most that any look of the last `down_after` seconds asked for, so a pause between two waves takes nothing away. Each change
begins that time anew, and so does a pause in which nobody measured anything: two quiet looks with ten blind minutes between them are not ten quiet
minutes (A5 of the review of 0.28.0). What could not be measured decides nothing."""
from __future__ import annotations

import math

SLACK = 0.1                   # within a tenth of what is meant nothing changes
UP_LOOKS = 2                  # one look can be a deploy, a backup, somebody's import
BLIND = 5, 90, 300            # without a look for longer than this part of `down_after`, but for so many seconds at least and at most, its time begins anew
PARTS = 200                   # the time before copies go is remembered in at most so many parts, however long it is


def wanted(copies: int, measures: dict[str, dict]) -> tuple[int, str]:
    """(copies that would carry it, which measure says so). A measure within the slack of what `copies` are meant to carry asks for no change."""
    most, why = 0, ""
    for name, m in sorted(measures.items()):
        load, each = float(m["load"]), float(m["each"])
        n = copies if abs(load / (each * copies) - 1) <= SLACK else max(1, math.ceil(load / each - 1e-9))
        if n > most:
            most, why = n, name
    return most, why


def _thin(past: list, width: float) -> list:
    """The looks, of each `width` seconds but one: the most that was asked for, at the time of the last. The newest stay as they are (UP_LOOKS)."""
    out: list = []
    for at, want in past[:-UP_LOOKS]:
        if out and at // width == out[-1][0] // width:
            out[-1] = [at, max(want, out[-1][1])]
        else:
            out.append([at, want])
    return out + past[-UP_LOOKS:]


def blind(down_after: float) -> float:
    """The longest pause between two looks that is no gap. The watchdog looks every 30 seconds, and one of its passes may take a minute."""
    return max(BLIND[1], min(BLIND[2], down_after / BLIND[0]))


def decide(copies: int, least: int, most: int, want: int | None, past: list, now: float, down_after: float) -> tuple[int, list]:
    """(copies from now on, the looks to remember). `past`: [[when, wanted], ...] since the last change; `want` None: not measured."""
    lo, hi = min(least, most), max(least, most)
    if not lo <= copies <= hi:                       # the limits are other ones now: they count before any load
        return max(lo, min(hi, copies)), []
    past = [x for x in past if isinstance(x, (list, tuple)) and len(x) == 2 and x[0] <= now]     # a clock that went back: those looks are no news
    if want is None:
        return copies, past
    past = _thin([*past, [now, want]], down_after / PARTS)
    if len(past) >= UP_LOOKS and (up := min(w for _, w in past[-UP_LOOKS:])) > copies and copies < hi:
        return min(hi, up), []
    if len(past) > 1 and past[-1][0] - past[-2][0] > blind(down_after):
        past = past[-1:]
    old = [x for x in past if x[0] <= now - down_after]
    recent = past[max(0, len(old) - 1):]             # the last one before the time began covers its start
    if old and (down := max(lo, max(w for _, w in recent))) < copies:
        return down, []
    return copies, recent
