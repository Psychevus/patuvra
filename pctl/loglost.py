"""Log lines nobody can read any more: what the journal did not take, and what went long before its time (docs/runbooks/troubleshooting.md).

Every container writes into this server's journal through Docker, so journald sees one sender. It takes so many lines of a sender in half a minute
(RateLimitBurst, more while the journal has room; stdout and stderr counted apart) and drops what comes after them, whoever wrote it: one app in
debug mode took the lines of all others with it. `pctl logs` showed the rest as if nothing was missing, and nobody was told (R14-343). What is taken
stays until the journal has its size: beside one app that writes much that is hours, not a month.

    record(p, ctx)          root, every minute (samples.py): what was dropped since the last look, and who had written most just then
    marked(p, ctx, lines)   an app's lines, with one of ours where others may be missing
    findings(p, ctx)        for the doctor
"""
from __future__ import annotations

import json
import os
import shlex
from collections import Counter
from pathlib import Path

import clock
import issues

RECORD = "logs-lost.json"
DAY, HOUR, KEPT = 86400, 3600, 3000                             # what the record speaks of, with a time for each half minute of it
DROPPED = "MESSAGE_ID=a596d6fe7bfa4994828e72309e95d61e"         # journald: "Suppressed 4711 messages from docker.service"
SAMPLE = 2000                                                   # so many lines say who writes most
PLACES = (Path("/var/log/journal"), Path("/run/log/journal"))
FILE = "in /etc/systemd/journald.conf.d/zz-own.conf first"       # the last file counts, and the next upgrade leaves the setting out of ours


def _record(p, ctx) -> dict:
    """A damaged one counts as none."""
    rec = p.read_json(ctx.state / RECORD, {})
    rec = rec if isinstance(rec, dict) else {}
    drops = [d for d in rec.get("drops") or [] if isinstance(d, dict) and isinstance(d.get("n"), int) and clock.within(d.get("ts"), DAY, p.now())] \
        if isinstance(rec.get("drops"), list) else []
    return {**rec, "drops": drops}


def _journal(p, fields: str, *asked: str) -> list[dict]:
    """The newest first: with `-n` and a time systemd 252 gives others than 255 otherwise."""
    out = []
    for line in p.run(["journalctl", "-q", "-r", "--no-pager", "-o", "json", f"--output-fields={fields}", *asked], check=False, timeout=60).stdout.splitlines():
        try:
            rec = json.loads(line)
            out.append({**rec, "at": int(rec["__REALTIME_TIMESTAMP"]) / 1e6})
        except (ValueError, KeyError, TypeError):
            continue
    return out


def _dropped(rec: dict) -> int:
    """How many lines of containers journald says it dropped."""
    words = str(rec.get("MESSAGE") or "").split()
    return int(words[1]) if len(words) > 2 and words[0] == "Suppressed" and words[1].isdecimal() and words[-1].endswith("docker.service") else 0


WRITERS = ("CONTAINER_TAG", "CONTAINER_NAME", "_SYSTEMD_UNIT", "SYSLOG_IDENTIFIER")


def _writer(rec: dict) -> str:
    """What finds the lines of who wrote this one, as journalctl takes it."""
    return next((f"{k}={rec[k]}" for k in WRITERS if rec.get(k)), "")[:200]


def _name(writer: str) -> str:
    """APP/ENV/SERVICE, "service NAME", or how else the journal calls it."""
    _, _, name = writer.partition("=")
    return "service " + name[len("paas/svc/"):] if name.startswith("paas/svc/") else name.removeprefix("paas/")


def _loudest(p, until: list[float], *asked: str) -> dict:
    """Who wrote most of the lines before each of these moments."""
    n = Counter(_writer(rec) for t in until
                for rec in _journal(p, ",".join(WRITERS), f"--until=@{int(t) + 1}", "-n", str(SAMPLE // len(until)), *asked))
    who, most = n.most_common(1)[0] if n else ("", 0)
    return {"who": who, "share": round(most / n.total(), 2)} if who else {}


def _oldest() -> float | None:
    """When the oldest journal file begins: the last part of its name says it. None while none was closed yet."""
    begins = []
    for place in PLACES:
        for d in os.scandir(place) if place.is_dir() else []:
            for name in os.listdir(d.path) if d.is_dir(follow_symlinks=False) else []:
                last = name.removesuffix(".journal").rpartition("-")[2]
                if name.startswith("system@"):
                    try:
                        begins.append(int(last, 16) / 1e6)
                    except ValueError:
                        continue
    return min(begins, default=None)


def record(p, ctx) -> None:
    """Written when there is something new, and once an hour."""
    now, rec = p.now(), _record(p, ctx)
    since = max([now - HOUR, *(d["ts"] for d in rec["drops"])])
    new = [{"ts": round(x["at"], 3), "n": n} for x in _journal(p, "MESSAGE", DROPPED, f"--since=@{int(since)}", "-n", str(KEPT))
           if x["at"] > since + .001 and (n := _dropped(x))]
    if new:
        new[0].update(_loudest(p, [new[0]["ts"]], "_SYSTEMD_UNIT=docker.service"))
        rec["drops"] = [*rec["drops"], *reversed(new)][-KEPT:]
    if again := not clock.within(rec.get("looked"), HOUR, now):
        was, begins = rec.get("begins"), _oldest()
        rec.update(looked=now, begins=begins)
        if begins and isinstance(was, (int, float)) and begins > was + 1:        # the files before it were removed, for want of room
            rec["short"] = {"ts": now, **_loudest(p, [now - (now - begins) * k / 4 for k in range(4)])} if now - begins < DAY else None
    if new or again:
        p.write_atomic(ctx.state / RECORD, json.dumps(rec))


def marked(p, ctx, lines: list[str]) -> list[str]:
    """`lines` begin with their time (journalctl -o short-iso). Who wrote too much is not said here: an account of one app reads these."""
    out, drops = [], _record(p, ctx)["drops"]
    at = clock.epoch(lines[0].split(" ", 1)[0]) if lines and drops else None
    if at is None:
        return lines
    drops = [d for d in drops if d["ts"] >= at]
    for line in [*lines, None]:
        t = clock.epoch(line.split(" ", 1)[0]) if line else None
        gone = [d for d in drops if line is None or t is not None and d["ts"] < t]
        if gone:
            drops = drops[len(gone):]
            out.append(f"-- lines may be missing here: the journal dropped {sum(d['n'] for d in gone):,} lines of all containers together until {p.iso(gone[-1]['ts'])} (pctl doctor) --")
        if line is not None:
            out.append(line)
    return out


def _most(rec: dict, share: float) -> tuple[str, dict]:
    """Its name, when it wrote so much of what was looked at; and the command that shows what it writes."""
    writer = str(rec.get("who") or "") if (rec.get("share") or 0) >= share else ""
    who = _name(writer)
    of = who.split("/") if writer.startswith("CONTAINER_TAG=paas/") else []                      # a container of the owner's may be called x/y/z too
    cmd = f"pctl logs {of[0]} {of[1]} --service {of[2]} -n 50" if len(of) == 3 else f"journalctl {shlex.quote(writer)} -n 50" if writer else "journalctl -n 200"
    return who, issues.act(cmd, "safe", "what it writes; with a quieter log level in its settings the others keep their lines")


def findings(p, ctx) -> list[dict]:
    rec, out = _record(p, ctx), []
    if drops := rec["drops"]:
        last = next((d for d in reversed(drops) if d.get("who")), {})
        who, look = _most(last, .5)
        out.append(issues.finding(
            "medium", "Log lines of the apps were dropped" + (f": {who} writes too many" if who else ""),
            [f"{sum(d['n'] for d in drops):,} lines of all containers together in the last day, the last time at {p.iso(drops[-1]['ts'])}",
             "the journal has one limit for all of them in each half minute (one for what they write to stdout, one for stderr): what comes after it is lost, whoever wrote it",
             *([f"{last['share']:.0%} of the lines right before were from {who}"] if who else [])],
            [{"text": f"{who or 'One of them'} writes a line for each thing it does, in a debug mode for one", "confidence": "medium"}],
            [look, issues.act("systemctl restart systemd-journald", "changes-state", f"where every line is worth its room: a larger RateLimitBurst {FILE}")],
            subject="host:logs"))
    short, begins = rec.get("short"), rec.get("begins")
    if isinstance(short, dict) and isinstance(begins, (int, float)) and clock.within(short.get("ts"), DAY, p.now()):
        who, look = _most(short, .3)
        out.append(issues.finding(
            "medium", "The logs of this server reach back a few hours only",
            [f"nothing from before {p.iso(begins)} is left: the journal has its size, and the oldest goes first",
             *([f"{short['share']:.0%} of the lines looked at were from {who}"] if who else [])],
            [{"text": f"{who or 'One app'} writes most of it", "confidence": "medium"}],
            [look, issues.act("systemctl restart systemd-journald", "changes-state", f"where the disk has more room: a larger SystemMaxUse {FILE}")],
            subject="host:logs-short"))
    return out
