"""When an app keeps its promise to visitors no longer. Pure: counts in, a verdict out (ADR 0009). docs/objectives.md.

An objective allows a share of requests to be bad. An app may use up that share faster for a while and still keep it over the day, so a breach is a speed held
for a long time that goes on now: over the long part of a window, and over its last short part as well, or an hour of errors that ended would still be one. The
three speeds are those of Google's SRE workbook, chapter 5. What few requests may show by chance is no breach."""
from __future__ import annotations

WINDOWS = ((60, 5, 14.4), (360, 30, 6.0), (1440, 120, 3.0))          # minutes, its last minutes, so many times what is allowed
SPANS = tuple(sorted({m for w in WINDOWS for m in w[:2]}))
LEAST = 10                    # requests in the long part
SURE = 0.001                  # as likely, at most, that the objective is kept and this was chance
CALM = 900                    # seconds without a breach before it is said to be over


def limit(share: float, times: float) -> float:
    """The share of bad requests that is too many. Where the objective is so wide that `times` of it is all of them, half of what is left."""
    return min(share * times, (1 + share) / 2)


def judge(seen: dict[int, tuple[int, int]], share: float, tail) -> tuple[str, dict]:
    """("burning", what) | ("fine", {}) | ("unknown", {}): `seen`: minutes -> (bad, all); `tail(k, n, p)`: how likely k or more of n are at p."""
    quiet = False
    for long, short, times in WINDOWS:
        (bad, n), (b, m), most = seen[long], seen[short], limit(share, times)
        if n < LEAST or bad / n <= most or tail(bad, n, share) >= SURE:
            continue
        if not m:                      # nobody came in the last minutes: no sign that it is over
            quiet = True
        elif b / m > most:
            return "burning", {"minutes": long, "bad": bad, "of": n, "times": round(bad / n / share, 1)}
    return ("unknown", {}) if quiet else ("fine", {})


def step(was: dict, state: str, what: dict, now: float) -> tuple[dict, str]:
    """(what to remember, "breached" | "worse" | "met" | ""). `was`: what the last look left; empty when all was well.
    Worse is said once, of a breach that goes at the fastest of the speeds: all the others have time until somebody looks."""
    if state == "burning":
        if not was:
            return {"since": now, "fast": what["minutes"] == WINDOWS[0][0], **what}, "breached"
        fast = what["minutes"] == WINDOWS[0][0]
        return {**was, **what, "calm": None, "fast": fast or bool(was.get("fast"))}, "worse" if fast and not was.get("fast") else ""
    if not was or state == "unknown":
        return {**was, "calm": None} if was else {}, ""
    calm = was.get("calm") or now
    return ({}, "met") if now - calm >= CALM else ({**was, "calm": calm}, "")
