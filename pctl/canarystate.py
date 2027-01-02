"""What a canary's record says, and which of its copies counts. Pure: no files, no Docker, no clock (ADR 0009).

A canary is written down twice (in the environment's directory and in root's ledger), and the front door was told a third time
what it serves (routes.json). Up to 0.27 the first file alone decided whether there was a canary at all: lost, it was "no
canary"; with only a release id in it, it was one, and every reader after that failed; torn, the copy counted, also one
from before a person's decision was needed. Each time everybody went to a release that may not read what the newer one wrote.

Here absence is no decision. A canary ends by a record that says so (`end`), written before anything of it is taken away. Each
record carries a number (`seq`), and the copy is written first, so what is announced is in it. When the files do not agree, or say
less than the door was told, the stricter reading counts: the split that was served stays, and a person decides (`held`).

One of the two alone may be from before the last decision, and nothing in it says so: on a full disk a hold is written in one place only (R15-134). So
each has a note beside it that says which record both have. The notes are taken away before a decision that holds something back is written, which needs
no room, and made again when both have it. A record that is alone counts as it is when the note of the lost one names it, and held when not: where the
decision was written, the note could be taken away too. A file that could not be written, so is from before it, is taken away as well.

    wrong(st)                       why this is not the record of a canary; "" when it is one
    read(value)                     (kind, record) of what one file holds: LIVE, ENDED or DAMAGED
    end(st, why, at, back)          the last record of one; retreat(record): what is left to tell of one that was taken back
    resolve(first, copy, door, over, beside)  (what, record): NONE, LIVE, ENDED, DOUBT, LOST or GONE
    note(st)                        what stands beside either file when both have this record
    shares(stable, canary, percent)     the weights of the split, as small as they can be
    rule(st)                        what the step that runs now has to meet, and for how long
    segment_match(segment)          who gets the canary at every step, as the front door asks it
"""
from __future__ import annotations

import math
import re

FORMAT = 2
LIVE, ENDED, DAMAGED, ABSENT, HIDDEN = "live", "ended", "damaged", "absent", "hidden"        # one file; HIDDEN: not for this reader
NONE, DOUBT, LOST, GONE = "none", "doubt", "lost", "gone"
#   DOUBT  a record is there, and it may be from before a decision: it counts, held
#   LOST   no record can be read, and the door serves the split: the record is made again from what the door was told, held
#   GONE   no record can be read, and the door serves the previous release alone: nothing to keep
RID = re.compile(r"[0-9a-f]{16}(?:[0-9a-f]{48})?")


def _whole(x, least: int, most: int) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and least <= x <= most


def _number(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x) and x >= 0


def _rid(x) -> bool:
    return isinstance(x, str) and bool(RID.fullmatch(x))


def _steps(x) -> bool:
    return isinstance(x, list) and 1 <= len(x) <= 5 and all(_whole(s, 0, 99) for s in x)


def _slo(x) -> bool:
    return x is None or isinstance(x, dict) and all(_number(v) for v in x.values())


def _rules(x) -> bool:
    return x is None or isinstance(x, list) and bool(x) and all(
        isinstance(r, dict) and _slo(r.get("slo")) and _whole(r.get("step_seconds"), 1, 86400) and _whole(r.get("min_requests"), 1, 1_000_000)
        and isinstance(r.get("require_traffic"), bool) for r in x)


def _held(x) -> bool:
    return x is None or isinstance(x, dict) and bool(x) and isinstance(x.get("changes", []), list)


# every field a reader takes: the check, and whether the record may be without it (it came later, or is only shown)
FIELDS = {
    "release": (_rid, False), "previous": (_rid, False),
    "project": (lambda x: isinstance(x, str) and bool(x), False),
    "upstream": (lambda x: isinstance(x, str) and bool([u for u in x.split(",") if u]), False),
    "steps": (_steps, False), "step": (lambda x: _whole(x, 0, 4), False), "weight": (lambda x: _whole(x, 0, 99), False),
    "step_seconds": (lambda x: _whole(x, 1, 86400), False), "min_requests": (lambda x: _whole(x, 1, 1_000_000), False),
    "secret": (lambda x: isinstance(x, str) and 0 < len(x) <= 256, False),
    "started": (_number, False), "step_started": (_number, False),
    "source": (lambda x: isinstance(x, str), False), "reason": (lambda x: x is None or isinstance(x, str), False),
    "evidence": (lambda x: isinstance(x, list) and all(isinstance(e, dict) for e in x), False),
    "require_traffic": (lambda x: isinstance(x, bool), True), "slo": (_slo, True), "t0": (lambda x: x is None or _number(x), True),
    "rules": (_rules, True), "segment": (lambda x: x is None or not segment_wrong(x), True),
    "secrets": (lambda x: _whole(x, 0, 1 << 31), True), "held": (_held, True),
    "v": (lambda x: _whole(x, FORMAT, 1 << 31), True), "seq": (lambda x: _whole(x, 0, 1 << 62), True),
}


def wrong(st) -> str:
    if not isinstance(st, dict):
        return f"it holds a {type(st).__name__}, not a record"
    for name, (good, may_lack) in FIELDS.items():
        if name not in st:
            if not may_lack:
                return f"it does not say {name}"
        elif not good(st[name]):
            return f"its {name} cannot be used"
    if st["step"] >= len(st["steps"]):
        return "its step is none of its steps"
    if st.get("rules") is not None and len(st["rules"]) != len(st["steps"]):
        return "it does not have a rule for each step"
    if st["release"] == st["previous"]:
        return "it names one release twice"
    return ""


def end(st: dict, why: str, at: str, back: dict | None = None) -> dict:
    """The last record of a canary. A version before this one finds no release in it, so to it there is no canary. `back`: it is taken
    back (by whom, and whether its release counts as failed), and the record keeps what there is to tell until that is told (`retreat`)."""
    return {"v": FORMAT, "ended": {"release": st.get("release"), "started": st.get("started"), "why": why[:200], "at": at,
                                   **({"back": {**back, "canary": st}} if back else {})}, "seq": seq(st) + 1}


def retreat(rec) -> dict | None:
    """Of the last record of a canary that was taken back: {canary, by, failed, why}. None: it ended in another way, or says nothing more."""
    over = rec.get("ended") if isinstance(rec, dict) else None
    back = over.get("back") if isinstance(over, dict) else None
    if not isinstance(back, dict) or wrong(back.get("canary")):
        return None
    return {"canary": back["canary"], "by": str(back.get("by") or "the platform"), "failed": back.get("failed") is not False, "why": str(over.get("why") or "")}


def seq(rec) -> int:
    n = rec.get("seq") if isinstance(rec, dict) else 0
    return n if _whole(n, 0, 1 << 62) else 0


def read(rec) -> tuple[str, dict | str]:
    if isinstance(rec, dict) and "release" not in rec and isinstance(rec.get("ended"), dict):
        return ENDED, rec
    why = wrong(rec)
    return (DAMAGED, why) if why else (LIVE, rec)


def _same(a: dict, b: dict) -> bool:
    """The same canary, not another one of the same release."""
    return a.get("release") == b.get("release") and (a.get("started") is None or b.get("started") is None or a["started"] == b["started"])


def _rank(st: dict) -> tuple:
    return st["started"], seq(st), bool(st.get("held")), -st["weight"]


def doubt(st: dict, why: str, weight: int | None = None) -> dict:
    """The same canary, held for a person: what the platform decided last about it is not known."""
    return {**st, "weight": weight if _whole(weight, 0, 99) else st["weight"],
            "held": {"by": "the platform", "why": why[:300], "state": "unknown", "changes": [], "kind": "record"}}


def note(st: dict) -> dict:
    return {"started": st["started"], "seq": seq(st)}


def _outlived(st: dict, first: str, copy: str, door: dict | None, beside) -> bool:
    """The other record is gone or damaged, and it may have said more than this one."""
    if first == LIVE and copy not in (DAMAGED, ABSENT):
        return False
    if "v" not in st:                                # up to 0.27 the first file was written first, and up to 0.26 there was no other
        return first != LIVE
    return beside != note(st) and not (seq(st) == 1 and door == {})      # its start was cut off before anybody was sent to it: nothing was decided yet


def resolve(first: tuple, copy: tuple, door: dict | None, over, beside=None) -> tuple[str, dict | None]:
    """`first`, `copy`: what `read` said of the two files, or (ABSENT, None), or (HIDDEN, None). `door`: the canary the front
    door was told last ({} = none; None = nobody can say). `over(st)`: the environment's other records say that this one ended.
    `beside`: with one of the two alone, the note beside the other (`note`); None: it is not there, or cannot be read."""
    live = [r for k, r in (first, copy) if k == LIVE]
    tomb = next((r["ended"] for k, r in (copy, first) if k == ENDED), None)
    if live:
        st = max(live, key=_rank)
        if tomb and _same(tomb, st) or over(st, first[0] == LIVE):
            return ENDED, st
        if st.get("held"):
            return LIVE, st
        told = door if door and _same(door, st) else {}
        if told.get("held") or seq(told) > seq(st):
            return DOUBT, doubt(st, "its record is older than what the front door was told: it was held, or a step further", told.get("weight"))
        if _outlived(st, first[0], copy[0], door, beside):
            return DOUBT, doubt(st, f"{'its record' if first[0] != LIVE else 'the copy of its record'} was lost, and the other one may be from before it was held",
                                told.get("weight"))
        return LIVE, st
    if tomb:
        return ENDED, None
    kinds = {first[0], copy[0]}
    if DAMAGED not in kinds and (HIDDEN in kinds or not door):
        return NONE, None
    if door == {}:
        return GONE, None
    if door and over(door, False):
        return ENDED, None
    return LOST, None


def rule(st: dict) -> dict:
    """What the step that runs now has to meet (`slo`), on how many requests, and for how long: its own, or the release's."""
    own = {k: st.get(k) for k in ("slo", "step_seconds", "min_requests")} | {"require_traffic": bool(st.get("require_traffic"))}
    return {**own, **(st["rules"][st["step"]] if st.get("rules") else {})}


# Whoever is named by a header or a cookie gets the canary at every step. It decides who tries a release first, never who may: anybody can send either.
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
VALUE = re.compile(r"[A-Za-z0-9._~-]{1,128}")              # nothing the front door would read as a pattern or a variable
TAKEN = {"host", "cookie", "authorization", "connection", "upgrade", "content-length", "transfer-encoding", "te", "trailer"}


def segment_wrong(x) -> str:
    if not isinstance(x, dict) or not ({*x} == {"header", "value"} or {*x} == {"cookie", "value"}):
        return 'names one header or one cookie, and its value: { header = "X-Beta", value = "yes" }'
    name = x.get("header", x.get("cookie"))
    if not isinstance(name, str) or not NAME.fullmatch(name) or not isinstance(x["value"], str) or not VALUE.fullmatch(x["value"]):
        return "takes a name of letters, digits, - and _, and a value of letters, digits and . _ ~ -"
    if "header" in x and (name.lower() in TAKEN or name.lower().startswith(("x-paas-", "x-forwarded-", "cf-"))):
        return f"cannot use the header {name}: it has a meaning already"
    if "cookie" in x and name.startswith("paas_"):
        return f"cannot use the cookie {name}: it is the platform's"
    return ""


def segment_match(x: dict) -> dict:
    if "header" in x:
        return {"header": {x["header"]: [x["value"]]}}
    return {"header_regexp": {"Cookie": {"pattern": rf"(?:^|;)\s*{re.escape(x['cookie'])}={re.escape(x['value'])}\s*(?:;|$)"}}}


def shares(stable: int, canary: int, percent: int) -> list[int]:
    """The weight of each upstream, the stable ones first: `percent` of the new visitors go to the canary, however many copies
    each side has. As small as they can be: the proxy uses up one weight before it goes on to the next, so with 90 and 10 the
    first 89 new visitors after every change of its configuration all went to the previous release."""
    w = max(0, min(99, int(percent)))
    out = [(100 - w) * canary] * stable + [w * stable] * canary
    by = math.gcd(*out) if out else 1
    return [x // by for x in out]
