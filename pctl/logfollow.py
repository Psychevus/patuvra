"""The last lines of a container's log, and new ones as they are written: `pctl logs`, Bridge, and `logs -f` on a laptop (docs/laptop.md).

One request waits for up to WAIT seconds until there is something new, and answers with it and with the place in the journal to go on from. So nothing is lost
between two requests, a connection that breaks costs one more request, and it passes every proxy. Root reads and takes the secrets out; the broker is given the rest."""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import selectors
import subprocess
import threading
import time

import logsearch

WAIT = 25                               # seconds
MOST = 2000                             # lines of one answer; the next one goes on after them
SIZE = logsearch.SIZE                   # characters
TOGETHER = 0.25                         # seconds after the first line for those written with it
PLACES = 12                             # that wait at a time. The next one is answered at once with what there is, and asks again
PLACE = re.compile(r"s=[0-9a-f]{32};i=[0-9a-f]{1,16};b=[0-9a-f]{32};m=[0-9a-f]{1,16};t=[0-9a-f]{1,16};x=[0-9a-f]{1,16}|@[0-9]{1,11}\.[0-9]{6}")
FIELDS = "MESSAGE,_HOSTNAME,SYSLOG_IDENTIFIER,_PID"
waiting = threading.BoundedSemaphore(PLACES)


def place(said) -> str | None:
    if said in (None, ""):
        return None
    if not PLACE.fullmatch(str(said)):
        raise logsearch.Wrong("`after` is what the answer before gave")
    return str(said)


def when(at: str) -> float:
    """The time of a place in the journal."""
    return float(at[1:]) if at.startswith("@") else int(re.search(r";t=([0-9a-f]+)", at)[1], 16) / 1e6


def _lines(e: dict) -> list[str]:
    """An entry as `journalctl -o short-iso` writes it, and as the other answers of the API have it."""
    said = e.get("MESSAGE")
    said = bytes(said).decode(errors="replace") if isinstance(said, list) else "" if said is None else str(said)
    at = dt.datetime.fromtimestamp(int(e["__REALTIME_TIMESTAMP"]) / 1e6).astimezone().isoformat(timespec="seconds")
    head = f"{at} {e.get('_HOSTNAME', '-')} {e.get('SYSLOG_IDENTIFIER', '-')}" + (f"[{e['_PID']}]" if e.get("_PID") else "") + ": "
    return [head + part for part in said.split("\n")]


def _read(argv: list[str], until: float | None = None, most: int = MOST) -> list[tuple[list[str], str]]:
    """What journalctl says, each entry as (its lines, its place): all of it, or with `until`, for one that follows the journal, the first that come until then."""
    proc = subprocess.Popen(["journalctl", "-q", "--no-pager", "-o", "json", f"--output-fields={FIELDS}", *argv], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, lines, size, held, end = [], 0, 0, b"", until
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout, selectors.EVENT_READ)
            while lines < most and size < SIZE:
                left = None if end is None else end - time.monotonic()
                if left is not None and left <= 0 or not sel.select(left):
                    break
                if not (got := os.read(proc.stdout.fileno(), 1 << 16)):
                    break
                *whole, held = (held + got).split(b"\n")
                for raw in whole:
                    e = json.loads(raw)
                    out.append((_lines(e), e["__CURSOR"]))
                    lines, size = lines + len(out[-1][0]), size + sum(len(json.dumps(x)) for x in out[-1][0])
                    if lines >= most or size >= SIZE:
                        break
                if out and until is not None:
                    end = min(end, time.monotonic() + TOGETHER)
    finally:
        proc.kill()
        said = proc.stderr.read().decode(errors="replace").strip()
        proc.stdout.close()
        proc.stderr.close()
        proc.wait()
    if not out and proc.returncode > 0:
        raise OSError(said[:300] or f"journalctl ended with {proc.returncode}")
    return out


def _flat(entries: list) -> list[str]:
    return [line for lines, _ in entries for line in lines]


def _before(at: str, tag: str) -> list[str]:
    """What stands in front of this place, the entry there included, oldest first."""
    return _flat(_read(["-r", "-n", str(logsearch.LONG), *([f"--until={at}"] if at.startswith("@") else [f"--cursor={at}"]), tag])[::-1])


def follow(redact, app: str, env: str, service: str, after: str | None, n: int, wait: float) -> dict:
    """As root: {lines, after, busy}. Without `after` the last `n` lines, at once."""
    tag = f"CONTAINER_TAG=paas/{app}/{env}/{service}"
    busy, front = False, []
    if after is None:
        now = time.time()
        got = _read(["-r", "-n", str(max(n, 1)), tag], most=max(n, 1))[::-1]               # the newest first: what is too much is the oldest
        at, whole = got[-1][1] if got else f"@{now:.6f}", _flat(got)
        lines = whole[-n:] if n else []
        if _inside(lines):
            front = _before(got[0][1], tag)[:-len(got[0][0])] + whole[:-n]
    else:
        mine = waiting.acquire(blocking=False)
        try:
            busy = not mine and wait > 0
            argv = ["-f", "--no-tail", f"--since={after}" if after.startswith("@") else f"--after-cursor={after}", tag]
            got = _read(argv, time.monotonic() + (max(wait, 0.5) if mine else 0.5))
        finally:
            if mine:
                waiting.release()
        at, lines = got[-1][1] if got else after, _flat(got)
        if _inside(lines):
            front = _before(after, tag)
    kept = logsearch.keyless(front + lines)[len(front):]
    return {"lines": redact("\n".join(kept)).split("\n") if kept else [], "after": at, "busy": busy}


def _inside(lines: list[str]) -> bool:
    """Whether some of them may be from within a private key that began before them: then what stands in front of them decides."""
    return any(map(logsearch.inner, lines)) or bool(lines) and bool(logsearch.BASE64.fullmatch(logsearch.message(lines[0]).strip()))


def ask(p, ctx, app: str, env: str, service: str | None, after=None, n: int = 50, wait: float = 0) -> dict:
    """For whoever may read the app's log. {service, lines, after, busy, lost}"""
    import envstate
    import loglost
    p.validate_target(app, env)
    service = service or envstate.front(p, ctx, app, env)
    try:
        at = place(after)
    except logsearch.Wrong as e:
        raise p.PctlError(str(e)) from None
    if not logsearch.NAME.fullmatch(service):
        raise p.PctlError("invalid service name")
    if p.in_broker() and os.environ.get("PAAS_HOSTCTL"):
        import hostctl
        try:
            r = hostctl.call(["log-follow", app, env, service, at or "-", str(n), str(int(wait))], timeout=60)
            if r.returncode:
                raise p.PctlError(f"logs of {app}/{env}/{service}: {(r.stderr or '').strip()[:300] or 'not available'}")
            got = json.loads(r.stdout)
        except (OSError, EOFError):                          # host control ended while it waited: an upgrade, or it was restarted
            if at is None:
                raise p.PctlError(f"logs of {app}/{env}/{service}: host control does not answer now", hint="try again in a moment") from None
            got = {"lines": [], "after": at, "busy": True}
    else:
        got = follower(p, ctx)(app, env, service, at, n, wait)
    return {"service": service, **got, "lost": loglost.between(p, ctx, when(at), when(got["after"])) if at else 0}


def follower(p, ctx):
    """Root's side, for host control too."""
    def run(app: str, env: str, service: str, *said) -> dict:
        p.validate_target(app, env)
        p.load_redactions(ctx, app, env)
        try:
            return follow(p.redact, app, env, service, *said)
        except OSError as e:
            raise p.PctlError(f"the journal could not be read: {e}") from None
    return run
