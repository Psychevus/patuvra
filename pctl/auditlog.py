"""The audit trail as an auditor can trust it: every event also goes to the systemd journal (W-K-ORG, docs/audit.md).

events.jsonl lives in the state tree, which the console broker can write: a broker taken over can add, change or
remove lines there. Each event is therefore also sent to journald over its native socket. journald adds trusted fields
that the sender cannot set (_PID, _UID, _COMM, _SYSTEMD_UNIT, _BOOT_ID): an event the broker wrote says it came from
the broker's unit, whatever it claims, and the journal's files are outside every tree the broker may write.

    pctl events export --since 2026-12-01 [--until ...] [--out FILE]

writes one JSON line per journal event with its source, then a summary that compares the journal with events.jsonl:
lines in the file that the journal never saw (added afterwards) and journal events missing from the file (removed
or never written there) are listed, not reconciled.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import json
import math
import os
import re
import socket
import subprocess
from pathlib import Path

import safefs


def run_id(environ=None, euid: int | None = None) -> str:
    """The id every event of one process carries as "run" (§18 of the review after 0.24.0: correlation).

    Root in a systemd unit (a Bridge action through rootcall, a timer) takes the unit's invocation id: the one
    rootcall's bridge.root_action event names as "unit" and journald keeps as _SYSTEMD_INVOCATION_ID, so a person's
    action in Bridge, the root unit that ran it and everything that unit did share one id (`pctl events --run ID`).
    Anyone else, or root outside a unit (sudo clears the environment), gets a fresh id: an id is a label, never a
    permission, and a caller who is not root cannot choose the one root's records carry."""
    environ = os.environ if environ is None else environ
    euid = os.geteuid() if euid is None else euid
    inv = str(environ.get("INVOCATION_ID") or "")
    if euid == 0 and re.fullmatch(r"[0-9a-f]{32}", inv):
        return inv
    return os.urandom(16).hex()


RUN = run_id()

JOURNAL_SOCKET = "/run/systemd/journal/socket"
IDENTIFIER = "paas-event"
LEDGER_IDENTIFIER = "paas-ledger"        # the release-command ledger's witness (jobs.JournalWitness)
FIELD_NAME_RE = re.compile(r"[A-Z][A-Z0-9_]{0,63}\Z")       # journald: upper case, digits, "_", not starting with "_"
FIELD_VALUE_RE = re.compile(r"[A-Za-z0-9_.:/@+-]{1,200}\Z")
MAX_DATAGRAM = 48 * 1024
SOURCE_FIELDS = ("_SYSTEMD_UNIT", "_SYSTEMD_INVOCATION_ID", "_UID", "_PID", "_COMM", "_BOOT_ID", "_HOSTNAME")


def encode(rec: dict, identifier: str = IDENTIFIER, fields: dict | None = None) -> bytes | None:
    """journald's native protocol for one record: KEY=value lines (none of them holds a newline: JSON escapes it).
    `fields` are extra journal fields to match on later (default: PAAS_EVENT, the event's kind)."""
    msg = json.dumps(rec, sort_keys=True, default=str, separators=(",", ":"))
    if fields is None:
        fields = {"PAAS_EVENT": str(rec.get("event", ""))}
    if "\n" in msg or not FIELD_VALUE_RE.match(identifier) or any(
            not FIELD_NAME_RE.match(str(k)) or "\n" in str(v) for k, v in fields.items()):
        return None
    data = (f"MESSAGE={msg}\nPRIORITY=6\nSYSLOG_IDENTIFIER={identifier}\n" +
            "".join(f"{k}={v}\n" for k, v in fields.items())).encode()
    return data if len(data) <= MAX_DATAGRAM else None


def send(rec: dict, path: str = JOURNAL_SOCKET, identifier: str = IDENTIFIER, fields: dict | None = None) -> bool:
    """Best effort: an event that cannot reach the journal is still in events.jsonl, and the export says which."""
    data = encode(rec, identifier, fields)
    if data is None or not os.path.exists(path):
        return False
    with contextlib.suppress(OSError):
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(data, path)
            return True
    return False


SLACK = 5                       # seconds around the window: an event's own ts and its journal time differ a little


def window_time(t: str, runner=subprocess.run) -> tuple[float, str]:
    """A time as the operator wrote it -> (UNIX seconds, ISO 'Z' string). ISO dates and times are read here (no
    zone = UTC); anything else ("30 days ago", "yesterday") is resolved by systemd-analyze, which reads journalctl's
    own forms. journalctl itself is given "@seconds": systemd 252 (Debian 12) refuses an ISO "T...Z" time."""
    t = str(t).strip()
    with contextlib.suppress(ValueError):
        d = dt.datetime.fromisoformat(t[:-1] + "+00:00" if t[-1:] in ("Z", "z") else t)
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.timezone.utc)
        e = d.timestamp()
        return e, _iso(e)
    try:
        r = runner(["systemd-analyze", "timestamp", t], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        raise ValueError(f"cannot read the time {t!r}: {e}") from None
    m = re.search(r"UNIX seconds:\s*@(\d+(?:\.\d+)?)", r.stdout or "") if r.returncode == 0 else None
    if not m:
        raise ValueError(f"cannot read the time {t!r}: {((r.stderr or r.stdout or '').strip())[-200:]}")
    e = float(m.group(1))
    return e, _iso(e)


def _iso(e: float) -> str:
    return dt.datetime.fromtimestamp(e, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def journal(since: str, until: str | None = None, runner=subprocess.run) -> list[dict]:
    """The journal's events whose own ts lies in [since, until] (both normalised by window_time)."""
    s_epoch, s_iso = window_time(since, runner)
    u_epoch, u_iso = window_time(until, runner) if until else (None, None)
    argv = ["journalctl", "--no-pager", "-o", "json", f"SYSLOG_IDENTIFIER={IDENTIFIER}",
            "--since", f"@{max(0, math.floor(s_epoch) - SLACK)}"]
    if u_epoch is not None:
        argv += ["--until", f"@{math.ceil(u_epoch) + SLACK}"]
    r = runner(argv, capture_output=True, text=True, timeout=600)
    if r.returncode != 0:
        raise RuntimeError(f"journalctl failed: {(r.stderr or '').strip()[-200:]}")
    out = []
    for line in r.stdout.splitlines():
        with contextlib.suppress(ValueError):
            j = json.loads(line)                 # journalctl's own line; MESSAGE is what the sender wrote
            msg = j.get("MESSAGE")
            if isinstance(msg, list):            # journald sends a non-UTF-8 message as a byte list
                continue
            rec = safefs.loads(msg, "a journal message")    # any process may log as paas-event: deep is refused
            if isinstance(rec, dict) and _inside(rec, s_iso, u_iso):
                out.append({**rec, "source": {k.lstrip("_").lower(): j.get(k) for k in SOURCE_FIELDS if k in j}})
    return out


def _inside(rec: dict, since: str, until: str | None) -> bool:
    """The window rule both sides share: an event's own ts, ISO 'Z' strings compared as strings. An event without
    a string ts is kept on the journal side (the journal's own time put it in the window)."""
    ts = rec.get("ts")
    if not isinstance(ts, str) or not ts:
        return True
    return ts >= since and (until is None or ts <= until)


def key(rec: dict) -> str:
    return json.dumps({k: v for k, v in rec.items() if k != "source"}, sort_keys=True, default=str, separators=(",", ":"))


def compare(journal_events: list[dict], file_events: list[dict], since: str, until: str | None) -> dict:
    """Which events only one side has, within the window. since/until are ISO 'Z' strings (window_time)."""
    def inside(e):
        ts = str(e.get("ts", ""))
        return ts >= since and (until is None or ts <= until)
    j = {key(e) for e in journal_events}
    f = [e for e in file_events if inside(e)]
    fk = {key(e) for e in f}
    only_file = [e for e in f if key(e) not in j]
    only_journal = [e for e in journal_events if key(e) not in fk]
    return {"journal": len(journal_events), "file": len(f), "only_in_file": only_file[:200],
            "only_in_journal": only_journal[:200], "only_in_file_count": len(only_file),
            "only_in_journal_count": len(only_journal)}


def file_events(state: Path) -> list[dict]:
    out = []
    for name in ("events.jsonl.1", "events.jsonl"):
        p = state / name
        if p.is_symlink() or not p.is_file():
            continue
        try:
            raw = safefs.read_tail(p, 8 << 20, {state})     # root moves the file aside at 5 MB
        except (OSError, safefs.Unreadable):
            continue
        for line in (b.decode("utf-8", "replace") for b in safefs.last_lines(raw, 100_000)):
            with contextlib.suppress(ValueError):
                rec = safefs.loads(line, "an event line")
                if isinstance(rec, dict):
                    out.append(rec)
    return out


def gathered(ctx, since: str, until: str | None = None, runner=subprocess.run, only=None) -> tuple[list[dict], dict]:
    """The journal's events of the window, and how the file differs from them. `only(event)`: whose they are to be."""
    since = window_time(since, runner)[1]                # one form for the journal, the file and the summary
    until = window_time(until, runner)[1] if until else None
    jev, written = journal(since, until, runner), file_events(ctx.state)
    if only:
        jev, written = [e for e in jev if only(e)], [e for e in written if only(e)]
    cmp = compare(jev, written, since, until)
    summary = {"since": since, "until": until, **{k: v for k, v in cmp.items() if not k.startswith("only_in_") or
                                                  k.endswith("_count")},
               "only_in_file": cmp["only_in_file"], "only_in_journal": cmp["only_in_journal"],
               "by_source": {}}
    for e in jev:
        u = (e.get("source") or {}).get("systemd_unit") or "(no unit)"
        summary["by_source"][u] = summary["by_source"].get(u, 0) + 1
    return jev, summary


def export(ctx, since: str, until: str | None = None, out: str | None = None, runner=subprocess.run) -> dict:
    jev, summary = gathered(ctx, since, until, runner)
    lines = [json.dumps(e, sort_keys=True, default=str) for e in jev]
    if out:
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(lines + [json.dumps({"summary": summary}, sort_keys=True, default=str)]) + "\n")
        return {"file": out, "events": len(jev), **{k: summary[k] for k in ("file", "only_in_file_count",
                                                                            "only_in_journal_count", "by_source")}}
    return {"events": jev, "summary": summary}
