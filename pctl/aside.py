"""Work that rides on another command's run: the look from outside, the network check and the briefing on the minutely
metrics run, the host's profile on the hourly audit. A part that breaks must not take the run with it.

Up to 0.26 that was done by forgetting the error. A part that broke every time was a part nobody missed: the doctor and
Bridge went on showing what it had last found, and an app that went down after that stayed "up from outside". Now the
journal has the error, and once a part has failed three runs in a row for more than ten minutes the doctor says so, until
it works again.

    with aside.part(p, ctx, "the look from outside"):
        p.external_watch(ctx)
"""
from __future__ import annotations

import contextlib
import json
import os
import re

import unexpected

DIR = "asides"                     # in the state tree: one small file for each part that fails now
TRIES, AFTER_S = 3, 600


def _file(ctx, name: str):
    return ctx.state / DIR / (re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") + ".json")


@contextlib.contextmanager
def part(p, ctx, name: str, unread: list | None = None):
    """Runs its block; an error ends the block, not the caller, and puts the name in `unread` for a caller that says what
    it could not find out."""
    try:
        yield
    except Exception as e:                 # noqa: BLE001 - whatever it is, it belongs to this part
        p.log("warn", f"{name}: failed; the rest of this run goes on", error=type(e).__name__, about=unexpected.about(e) or None,
              at=unexpected.place(e))
        _failed(p, ctx, name, e)
        if unread is not None:
            unread.append(name)
    else:
        if _root():
            with contextlib.suppress(OSError):
                _file(ctx, name).unlink()


def _root() -> bool:
    return os.geteuid() == 0 and os.environ.get("PAAS_SANDBOXED") != "1"    # Bridge reads these files; root's runs write them


def _failed(p, ctx, name: str, e: BaseException) -> None:
    if not _root():
        return
    with contextlib.suppress(OSError):
        f = _file(ctx, name)
        old = p.read_json(f, {}) or {}
        f.parent.mkdir(parents=True, exist_ok=True)
        p.write_atomic(f, json.dumps({"part": name, "since": old.get("since") or p.iso(), "ts": p.iso(), "times": int(old.get("times") or 0) + 1,
                                      "error": p.redact(f"{type(e).__name__}: {unexpected.about(e)}".rstrip(": ")),
                                      "at": unexpected.place(e)}))


def findings(p, ctx) -> list[dict]:
    """The doctor's words for the parts that keep failing. Not while Docker is silent (that is said by itself, and is why),
    and not for a part nothing runs any more."""
    import clock
    import issues
    out: list[dict] = []
    if not p.docker_answers()[0]:
        return out
    for f in sorted((ctx.state / DIR).glob("*.json")):
        x = p.read_json(f, {}) or {}
        if int(x.get("times") or 0) < TRIES or not clock.within(x.get("ts"), 3 * 3600, p.now()) or \
                p.now() - p.parse_iso(x["since"]) < AFTER_S:
            continue
        out.append(issues.finding("medium", f"A part of the platform's own checks keeps failing: {x['part']}",
                                  [f"{x['times']} runs since {x['since']}, the last at {x['ts']}: {x['error']}",
                                   "what the doctor and the console show of it is what it found before that"],
                                  [{"text": f"an error in the platform or something it needs that is missing ({x.get('at')})", "confidence": "medium"}],
                                  [issues.act("journalctl --since -2h | grep 'the rest of this run goes on'", "safe", "the error of each run"),
                                   issues.act("pctl report", "safe", "if it stays: a report without secrets, for an issue")]))
    return out
