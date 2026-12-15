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
import json
import os
import socket
import subprocess
from pathlib import Path

JOURNAL_SOCKET = "/run/systemd/journal/socket"
IDENTIFIER = "paas-event"
MAX_DATAGRAM = 48 * 1024
SOURCE_FIELDS = ("_SYSTEMD_UNIT", "_UID", "_PID", "_COMM", "_BOOT_ID", "_HOSTNAME")


def encode(rec: dict) -> bytes | None:
    """journald's native protocol for one event: KEY=value lines (none of them holds a newline: JSON escapes it)."""
    msg = json.dumps(rec, sort_keys=True, default=str, separators=(",", ":"))
    kind = str(rec.get("event", ""))
    if "\n" in kind or "\n" in msg:
        return None
    data = f"MESSAGE={msg}\nPRIORITY=6\nSYSLOG_IDENTIFIER={IDENTIFIER}\nPAAS_EVENT={kind}\n".encode()
    return data if len(data) <= MAX_DATAGRAM else None


def send(rec: dict, path: str = JOURNAL_SOCKET) -> bool:
    """Best effort: an event that cannot reach the journal is still in events.jsonl, and the export says which."""
    data = encode(rec)
    if data is None or not os.path.exists(path):
        return False
    with contextlib.suppress(OSError):
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(data, path)
            return True
    return False


def journal(since: str, until: str | None = None, runner=subprocess.run) -> list[dict]:
    argv = ["journalctl", "--no-pager", "-o", "json", f"SYSLOG_IDENTIFIER={IDENTIFIER}", "--since", since]
    if until:
        argv += ["--until", until]
    r = runner(argv, capture_output=True, text=True, timeout=600)
    if r.returncode != 0:
        raise RuntimeError(f"journalctl failed: {(r.stderr or '').strip()[-200:]}")
    out = []
    for line in r.stdout.splitlines():
        with contextlib.suppress(ValueError):
            j = json.loads(line)
            msg = j.get("MESSAGE")
            if isinstance(msg, list):            # journald sends a non-UTF-8 message as a byte list
                continue
            rec = json.loads(msg)
            if isinstance(rec, dict):
                out.append({**rec, "source": {k.lstrip("_").lower(): j.get(k) for k in SOURCE_FIELDS if k in j}})
    return out


def key(rec: dict) -> str:
    return json.dumps({k: v for k, v in rec.items() if k != "source"}, sort_keys=True, default=str, separators=(",", ":"))


def compare(journal_events: list[dict], file_events: list[dict], since: str, until: str | None) -> dict:
    """Which events only one side has, within the window (ISO times compare as strings when both are UTC 'Z')."""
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
        import safefs
        try:
            raw = safefs.read_bounded(p)
        except (OSError, safefs.Unreadable):
            continue
        for line in raw.decode(errors="replace").splitlines():
            with contextlib.suppress(ValueError):
                rec = json.loads(line)
                if isinstance(rec, dict):
                    out.append(rec)
    return out


def export(ctx, since: str, until: str | None = None, out: str | None = None, runner=subprocess.run) -> dict:
    jev = journal(since, until, runner)
    cmp = compare(jev, file_events(ctx.state), since, until)
    lines = [json.dumps(e, sort_keys=True, default=str) for e in jev]
    summary = {"since": since, "until": until, **{k: v for k, v in cmp.items() if not k.startswith("only_in_") or
                                                  k.endswith("_count")},
               "only_in_file": cmp["only_in_file"], "only_in_journal": cmp["only_in_journal"],
               "by_source": {}}
    for e in jev:
        u = (e.get("source") or {}).get("systemd_unit") or "(no unit)"
        summary["by_source"][u] = summary["by_source"].get(u, 0) + 1
    if out:
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(lines + [json.dumps({"summary": summary}, sort_keys=True, default=str)]) + "\n")
        return {"file": out, "events": len(jev), **{k: summary[k] for k in ("file", "only_in_file_count",
                                                                            "only_in_journal_count", "by_source")}}
    return {"events": jev, "summary": summary}
