"""Searching what an app has written, back in time: `pctl logs --grep`, Bridge, the API and the AI tools.

The journal is read from its end, in parts, until enough is found or a bound is reached; the answer says how far back that was. So
a search costs what it reads and nothing is indexed, which is what an app that nobody searches should pay.

What is searched is the text that would be shown. The secrets are taken out of EVERY part first, before anything is compared: a
search in the text as it was written would answer whether a guess is a part of a secret, by what it finds, or by how long it takes."""
import datetime as dt
import json
import os
import re
import subprocess
import threading
from itertools import islice

import clock

MOST = 1000                  # lines of one answer
LONGEST = 200                # characters asked for
SECONDS = 8.0                # of looking
LINES = 400_000              # looked at
SIZE = 1_000_000             # characters of one answer, as JSON: host control sends it as a text in another one (4 MB at most)
PART = 4000                  # lines whose secrets are taken out together
KEY = "PRIVATE KEY-----"
LONG = 300                   # lines such a key may have
LATE = 60                    # seconds that a line may reach the journal after it was written

NAME = re.compile(r"[a-z][a-z0-9_-]{0,30}")
AGO = re.compile(r"([0-9]{1,6})([smhd])")
UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400}
HEAD = re.compile(r"\d{4}-\d\d-\d\dT\S+ \S+ [^:]*: ")               # journalctl -o short-iso, or short-iso-precise
BASE64 = re.compile(r"[A-Za-z0-9+/=]+")
FULL = re.compile(r"[A-Za-z0-9+/=]{40}")


class Wrong(ValueError):
    """Something that cannot be asked, in words for who asked."""


def moment(said, now: float, name: str = "since") -> float | None:
    """`2h` (that long ago) or a time; without an offset the server's own, as the log's lines have it."""
    said = str(said or "").strip()
    if not said:
        return None
    ago = AGO.fullmatch(said)
    t = now - int(ago[1]) * UNIT[ago[2]] if ago else clock.epoch(said)
    if t is None:
        raise Wrong(f"{name}: write 30m, 2h or 7d, or a time like 2026-12-30T14:00")
    return max(0.0, round(t, 6))


def written(t: float | None) -> str | None:
    """To the microsecond, as the lines have it: an app may write thousands in one second, and the next search begins there."""
    return None if t is None else dt.datetime.fromtimestamp(t, dt.timezone.utc).isoformat().replace("+00:00", "Z")


def asked(text, since, until, n, now: float) -> dict:
    """What `find` takes, from what somebody typed."""
    text = str(text or "").strip()
    if len(text) > LONGEST or not text.isprintable():
        raise Wrong(f"search for one line of at most {LONGEST} characters")
    begin, end = moment(since, now), moment(until, now, "until")
    if begin is not None and end is not None and begin > end:
        raise Wrong("the time asked for ends before it begins")
    return {"text": text, "since": begin, "until": end, "n": max(1, min(int(n), MOST))}


def message(line: str) -> str:
    """A line without its time and the names in front, which every line of a container has."""
    head = HEAD.match(line)
    return line[head.end():] if head else line


def _hidden(line: str) -> str:
    head = HEAD.match(line)
    return (head[0] if head else "") + "[REDACTED]"


def keyless(lines: list[str]) -> list[str]:
    """Without the inside of a private key that was written line by line, also when only its beginning or its end is among them, and when other
    lines came in between, as in an app that does several things at a time: nothing in those lines has a shape by which the redaction could know
    them. Oldest first."""
    if not any(KEY in line for line in lines):
        return lines
    out = list(lines)
    for i, line in enumerate(lines):
        begins, ends = "-----BEGIN " in line and KEY in line, "-----END " in line and KEY in line
        if begins and not ends:
            end = next((k for k in range(i + 1, min(i + LONG, len(out))) if "-----END " in lines[k]), None)
            inside = range(i + 1, end) if end else _parts(lines, range(i + 1, min(i + LONG, len(out))))
        elif ends and not begins:
            inside = _parts(lines, range(next((k + 1 for k in range(i - 1, max(i - LONG, -1), -1) if KEY in lines[k]), max(i - LONG, 0)), i))
            if i and i - 1 not in inside and BASE64.fullmatch(message(lines[i - 1]).strip()):          # the short line that a key ends with
                inside.append(i - 1)
        else:
            continue
        for k in inside:
            out[k] = _hidden(lines[k])
    return out


def inner(line: str) -> bool:
    """Whether this looks like a line from within a key: a long run of its letters, or a short word of them that is no word. A full line has 64 or 70."""
    said = message(line).strip()
    return bool(FULL.search(said)) or bool(BASE64.fullmatch(said)) and (said.endswith("=") or all(re.search(x, said) for x in ("[a-z]", "[A-Z]", "[0-9+/]")))


def _parts(lines: list[str], where: range) -> list[int]:
    """Which of these lines are a key's, when it is not known where it ends: those that look like it, and any one word right after such a line."""
    out: list[int] = []
    for k in where:
        if inner(lines[k]) or out and out[-1] == k - 1 and BASE64.fullmatch(message(lines[k]).strip()):
            out.append(k)
    return out


def find(redact, app: str, env: str, service: str, text: str, since: float | None, until: float | None, n: int, *,
         seconds: float | None = None) -> dict:
    """As root: {`lines` (oldest first), `looked_at`, `back_to`, `complete`, `why`}. Complete: nothing older was left out."""
    argv = ["nice", "-n", "10", "journalctl", "-q", "-r", "--no-pager", "-o", "short-iso-precise", *([f"--until=@{int(until) + LATE}"] if until is not None else []),
            f"CONTAINER_TAG=paas/{app}/{env}/{service}"]
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
    ended = threading.Event()                    # by us, because it took too long
    timer = threading.Timer(SECONDS if seconds is None else seconds, lambda: (ended.set(), proc.kill()))
    timer.daemon = True
    timer.start()
    try:
        got = _look(proc.stdout, ended, redact, text.lower(), since, until, n)
    finally:
        timer.cancel()
        proc.kill()
        said = proc.stderr.read()
        proc.stdout.close()
        proc.stderr.close()
        proc.wait()
    if not got["looked_at"] and proc.returncode > 0:
        raise OSError(said.strip()[:300] or f"journalctl ended with {proc.returncode}")
    return got


def _look(source, ended, redact, want: str, since: float | None, until: float | None, n: int) -> dict:
    held: list[str] = []                         # read and not looked at yet, oldest first
    found: list[str] = []                        # newest first
    seen, size, back, why, last = 0, 0, None, None, False
    while not last and not why:
        more = [line.rstrip("\n") for line in islice(source, PART + LONG - len(held))]
        last = len(held) + len(more) < PART + LONG
        held = keyless(more[::-1] + held)
        part, held = (held, []) if last else (held[-PART:], held[:-PART])
        seen += len(part)
        back = _time(part[0]) or back if part else back
        text = redact("\n".join(part))
        if part and want in text.lower():
            for line in reversed(text.split("\n")):
                if want in message(line).lower() and _within(line, since, until):
                    size += len(json.dumps(line))
                    if len(found) == n or size > SIZE:
                        why = "found" if len(found) == n else "size"
                        break
                    found.append(line)
        if why:
            back = _time(found[-1]) if found else back
        elif part and since is not None and max((_time(x) or 0 for x in part), default=0) < since:          # all of it: a clock set back leaves older times among newer ones
            last = True
        elif ended.is_set():
            why = "time"
        elif seen >= LINES and not last:
            why = "lines"
    whole = why is None
    if whole and since is not None:
        back = max(since, back or since)
    return {"lines": found[::-1], "looked_at": seen, "back_to": written(back), "complete": whole, "why": why}


def _time(line: str) -> float | None:
    return clock.epoch(line.split(" ", 1)[0])


def _within(line: str, since: float | None, until: float | None) -> bool:
    if since is None and until is None:
        return True
    t = _time(line)
    return t is None or (since is None or t >= since) and (until is None or t <= until)


def search(p, ctx, app: str, env: str, service: str | None, *, text="", since=None, until=None, n=200) -> dict:
    """For whoever may read the app's log. Root looks itself; the broker asks host control, which gives it no line that root has not redacted."""
    import envstate
    import loglost
    p.validate_target(app, env)
    service = service or envstate.front(p, ctx, app, env)
    if not NAME.fullmatch(service):
        raise p.PctlError("invalid service name")
    try:
        ask = asked(text, since, until, n, p.now())
    except ValueError as e:
        raise p.PctlError(str(e)) from None
    if p.in_broker() and os.environ.get("PAAS_HOSTCTL"):
        import hostctl
        r = hostctl.call(["log-search", app, env, service, *("-" if ask[k] is None else str(ask[k]) for k in ("since", "until", "n")), ask["text"]], timeout=60)
        if r.returncode:
            raise p.PctlError(f"logs of {app}/{env}/{service}: {(r.stderr or '').strip()[:300] or 'not available'}")
        got = json.loads(r.stdout)
    else:
        got = finder(p, ctx)(app, env, service, **ask)
    return {**got, "service": service, "since": written(ask["since"]), "until": written(ask["until"]), "lost": loglost.between(p, ctx, clock.epoch(got["back_to"]), ask["until"])}


def finder(p, ctx):
    """Root's search, for host control too."""
    def run(app: str, env: str, service: str, **ask) -> dict:
        p.load_redactions(ctx, app, env)
        try:
            return find(p.redact, app, env, service, **ask)
        except OSError as e:
            raise p.PctlError(f"the journal could not be read: {e}") from None
    return run


WHY = {"found": "there may be older ones", "size": "the answer is as long as it may be", "time": f"it stopped after {SECONDS:.0f} seconds",
       "lines": f"it stopped after {LINES:,} lines"}


def words(got: dict) -> str:
    """What the answer is worth, for a person."""
    n, back = len(got["lines"]), got["back_to"]
    if not got["looked_at"]:
        return "nothing was written there" + (" in that time" if got["since"] or got["until"] else "")
    out = f"{n:,} {'line' if n == 1 else 'lines'} found; {got['looked_at']:,} looked at, back to {back}"
    out += f": {WHY[got['why']]}. Go on with --until {back}" if not got["complete"] else "" if got["since"] else ", where this log begins"
    if got["lost"]:
        out += f". The journal dropped {got['lost']:,} lines of all containers together in that time (pctl doctor)"
    return out
