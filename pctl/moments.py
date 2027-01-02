"""What the archives of the engines have in common, whatever each engine writes into its own: base backups with a record of each, times a person
can name, the unbroken spans that a restore can reach, and what a restore of the service put aside.

    pitr.py     PostgreSQL: its WAL, a segment at a time
    binlog.py   MariaDB: its binary log, which it writes here itself

Both keep it in a volume of its own, `paas-svc-NAME-wal`, which the nightly backup and the standby take: `archive/` for the log, `base/ID/` for
the base backups, `before-restore-TIME/` for both of them as they were before a restore, where another numbering began."""
from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import re
import shutil
import time
from pathlib import Path

import aside
import clock
import safefs

ARCHIVE_DIR, BASE_DIR, MOUNT = "archive", "base", "/wal"
ASIDE = "before-restore-"          # both of them as they were, inside the volume, when the service was restored from a backup (svcrestore.py)
BASE_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z$")
DB_RE = re.compile(r"^[a-z][a-z0-9_]{0,40}$")
DEFAULT_KEEP_DAYS, MAX_KEEP_DAYS = 7, 35
READING = "pitr-info.json"             # root's reading of an archive, for Bridge, whose user cannot open the volume (state_dir/NAME/)
READ_EVERY, READ_FRESH = 600, 3600


class PitrError(Exception):
    pass


def volume(name: str) -> str:
    return f"paas-svc-{name}-wal"


def parse_time(text: str) -> dt.datetime:
    """An ISO 8601 time with a zone (2026-12-11T20:15:00Z, ...+03:30); a time without one is refused, not guessed."""
    t = str(text or "").strip()
    try:
        v = dt.datetime.fromisoformat(t.replace("Z", "+00:00"))
    except ValueError as e:
        raise PitrError(f"--to: an ISO time with its zone, such as 2026-12-11T20:15:00Z, not {t!r}") from e
    if v.tzinfo is None:
        raise PitrError("--to: give the time zone too (Z for UTC, or +03:30); a bare time would be guessed")
    return v.astimezone(dt.timezone.utc)


def iso(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def stamp(t: dt.datetime | None = None) -> str:
    return (t or dt.datetime.now(dt.timezone.utc)).strftime("%Y%m%dT%H%M%SZ")


def at(epoch: float) -> dt.datetime:
    return dt.datetime.fromtimestamp(epoch, dt.timezone.utc)


def keep(svc: dict, asked: int | None) -> int:
    """How many days an archive is kept: what is asked for now, what was asked for before, or a week."""
    days = (svc.get("pitr") or {}).get("keep_days") or DEFAULT_KEEP_DAYS if asked is None else asked
    if not isinstance(days, int) or not 1 <= days <= MAX_KEEP_DAYS:
        raise PitrError(f"--keep-days: 1 to {MAX_KEEP_DAYS}")
    return days


# ------------------------------------------------------------------------------------------ the volume
def mount(p, svc: dict) -> str:
    info = json.loads(p.run(["docker", "volume", "inspect", volume(svc["name"])]).stdout)[0]
    labels = info.get("Labels") or {}
    if labels.get("paas.service-name") != svc["name"]:
        raise PitrError(f"volume {volume(svc['name'])} does not belong to service {svc['name']}")
    return info["Mountpoint"]


def init_volume(p, name: str, kind: str, image: str, uid: int) -> str:
    """The archive volume, labelled for the host backup, with its two folders owned by the engine's uid."""
    vol = volume(name)
    if p.run(["docker", "volume", "inspect", vol], check=False).returncode != 0:
        p.run(["docker", "volume", "create", "--label", "paas.platform=true", "--label", f"paas.stateful={kind}-wal",
               "--label", f"paas.service-name={name}", "--label", "paas.backup=true", vol])
    p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE",
           "--cap-add", "FOWNER", "-v", f"{vol}:/w", "--entrypoint", "sh", image, "-c",
           f"mkdir -p /w/{ARCHIVE_DIR} /w/{BASE_DIR} && chown {uid}:{uid} /w /w/{ARCHIVE_DIR} /w/{BASE_DIR} && chmod 700 /w"])
    return vol


def set_aside(p, name: str, image: str, uid: int) -> str | None:
    """Another engine writes into this volume from now on: what is there goes into a folder of its own, for as long as an archive is
    kept (old_ones). That folder's name, or None: there was nothing."""
    old = f"{ASIDE}{stamp()}"
    r = p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--user", f"{uid}:{uid}", "--cap-drop", "ALL", "-v", f"{volume(name)}:/w",
               "--entrypoint", "sh", image, "-c",
               f"cd /w && if [ -n \"$(ls -A {ARCHIVE_DIR} {BASE_DIR} | grep -v ':$' | head -1)\" ]; then mkdir {old} && "
               f"mv {ARCHIVE_DIR} {BASE_DIR} {old}/ && mkdir {ARCHIVE_DIR} {BASE_DIR} && echo moved; fi"])
    return old if "moved" in (r.stdout or "") else None


# ------------------------------------------------------------------------------------------ what is in it
def bases(root: str) -> list[dict]:
    """Finished base backups, oldest first (a base without its record is unfinished and ignored)."""
    out = []
    d = os.path.join(root, BASE_DIR)
    with contextlib.suppress(FileNotFoundError):
        for n in sorted(os.listdir(d)):
            rec = os.path.join(d, n, "backup.json")
            if BASE_RE.match(n) and os.path.isfile(rec) and not os.path.islink(rec):
                with contextlib.suppress(ValueError, OSError):
                    out.append({"id": n, **safefs.load_json(Path(rec))})
    return out


def new_id(root: str) -> str:
    """What the next base backup is called. Two within one second, or a clock that was set back: the second one failed, and took the first
    one away with it."""
    when = dt.datetime.now(dt.timezone.utc)
    while os.path.lexists(os.path.join(root, BASE_DIR, sid := stamp(when))):
        when += dt.timedelta(seconds=1)
    return sid


def _put_aside(folder: str) -> dt.datetime | None:
    with contextlib.suppress(ValueError):
        if folder.startswith(ASIDE):
            return dt.datetime.strptime(folder.removeprefix(ASIDE), "%Y%m%dT%H%M%SZ").replace(tzinfo=dt.timezone.utc)
    return None


def formers(root: str) -> list[tuple[str, dt.datetime]]:
    """The archives of this service before each of its restores, oldest first: the folder, and when it was put aside."""
    out = []
    with contextlib.suppress(FileNotFoundError):
        out = [(e.name, when) for e in os.scandir(root) if (when := _put_aside(e.name)) and e.is_dir(follow_symlinks=False)]
    return sorted(out, key=lambda x: x[1])


def archive_at(root: str, target: dt.datetime) -> str:
    """The folder of the archive that was being written at `target` ("" for the one in use). Up to 0.26 no command read one that a
    restore had put aside: the days before it were out of reach, although they were there."""
    return next((name for name, until in formers(root) if target <= until), "")


def spans(written: dict[int, float], bs: list[dict], number) -> list[dict]:
    """The spans of time a restore can reach, oldest first: each from the end of a base backup to the last part of the log that
    follows its start without a gap; "beyond" of the last one: when there is more, and a gap before it. `written`: when each numbered part of the log was last written; `number(base)`: the part that base
    begins in, -1 where its record does not say. Until 0.25 the window ran from the oldest base to the newest segment whatever was
    missing between them: archiving off for an hour, or one lost segment, and it promised times that nothing can bring back."""
    out: list[dict] = []
    for b in bs:
        if clock.ahead(b.get("done_epoch")):
            continue                                  # made while the clock was ahead
        done, last, n = float(b.get("done_epoch") or 0), None, number(b)
        if out and out[-1]["_last"] is not None and n <= out[-1]["_last"] + 1:
            last = out[-1]["_last"]                   # on the same unbroken run as the base before it
        else:
            while n in written:
                last, n = n, n + 1
        end = max(done, written[last]) if last is not None else done       # a base holds the log written during it
        if out and last is not None and out[-1]["_last"] == last:
            out[-1].update(bases=out[-1]["bases"] + 1, to_epoch=max(out[-1]["to_epoch"], end))
        else:
            out.append({"from_epoch": done, "to_epoch": end, "bases": 1, "_last": last, "_first": number(b)})
    if out and written and -1 < out[-1]["_first"] < (newest := max(written)) and newest != out[-1]["_last"]:
        out[-1]["beyond"] = iso(at(written[newest]))     # a part after the newest base is gone: nothing leads to what was written after it
    for s in out:
        s.pop("_first")
        s.pop("_last")
        s.update({"from": iso(at(s["from_epoch"])), "to": iso(at(s["to_epoch"]))})
    return out


def window(root: str, parts, spans_of) -> dict:
    """What a restore can reach: "from" and "to" of the newest span, and every span when there are holes. The archive's size, and what it
    grew by in a day. "before": the spans of the archives that restores of the service put aside. `parts(root)`: (name, last written, bytes) of
    each part of the log; `spans_of(root)`: the engine's own spans()."""
    bs, segs, sp = bases(root), parts(root), spans_of(root)
    if sp and "beyond" in sp[-1]:                          # or the engine finished two parts while the folder was read: once more
        segs, sp = parts(root), spans_of(root)
    day = [s for s in segs if s[1] > time.time() - 86400]
    old = [os.path.join(root, name) for name, _ in formers(root)]
    was = [{k: x[k] for k in ("from", "to", "bases")} for d in old for x in spans_of(d)]
    return {"from": sp[-1]["from"] if sp else None, "to": sp[-1]["to"] if sp else None,
            "bases": len(bs), "segments": len(segs),
            "bytes": sum(s[2] for d in (root, *old) for s in parts(d)) + sum(int(b.get("bytes") or 0) for d in (root, *old) for b in bases(d)),
            "bytes_a_day": sum(s[2] for s in day),
            **({"beyond": sp[-1]["beyond"]} if sp and "beyond" in sp[-1] else {}),
            **({"spans": [{k: x[k] for k in ("from", "to", "bases")} for x in sp]} if len(sp) > 1 else {}), **({"before": was} if was else {})}


def reachable(sp: list[dict], target: dt.datetime) -> dict:
    """The unbroken span that holds `target`; what the archive does hold when none does."""
    t = target.timestamp()
    for s in reversed(sp):
        # Times are given in whole seconds: a base is from the second it ended in. Nothing was written after the last part, so a second later is the same
        # moment. It is not where a part is missing: what that one held of this second would be left out, and nobody would hear of it.
        if int(s["from_epoch"]) <= t <= s["to_epoch"] + (s is sp[-1] and "beyond" not in s):
            return s
    if not sp:
        raise PitrError("there is no finished base backup to start from; take one: pctl service pitr NAME base")
    if t < sp[0]["from_epoch"]:
        raise PitrError(f"no base backup finished before {iso(target)}; the earliest point is {sp[0]['from']}")
    if t > sp[-1]["to_epoch"] and "beyond" in sp[-1]:
        raise PitrError(f"the archive ends at {sp[-1]['to']}: a part of the log after that is missing, and nothing later can be brought back until there is a new "
                        "base backup (pctl service pitr NAME base)")
    if t > sp[-1]["to_epoch"]:
        raise PitrError(f"the archive ends at {sp[-1]['to']}, before {iso(target)} (the live engine archives a segment at least "
                        "once a minute while anything is written)")
    raise PitrError(f"the archive has a hole at {iso(target)}: it can bring back " + ", ".join(f"{s['from']} to {s['to']}" for s in sp[-4:]))


def due(root: str, spans_of, max_age_h: float) -> bool:
    """Whether the nightly care takes a base backup: there is none, the newest is too old, or the log behind it is broken."""
    bs = bases(root)
    return not bs or not clock.within(bs[-1].get("done_epoch"), max_age_h * 3600) or any("beyond" in s for s in spans_of(root)[-1:])


def starts(root: str, span: dict, target: dt.datetime | None = None) -> list[dict]:
    """The base backups `target` (None: the end of `span`) can be reached from, the nearest first."""
    end = iso(target) if target else "9"
    return [b for b in reversed(bases(root)) if span["from_epoch"] <= float(b.get("done_epoch") or 0) and str(b.get("done")) <= end and
            not clock.ahead(b.get("done_epoch"))]


def old_ones(root: str, keep_days: int, now: float, number) -> tuple[list[str], dict | None]:
    """Removes the base backups that no moment of the last keep_days needs: the newest that is older stays, or up to a day of what was promised could not be
    reached (up to 0.27: with one day, right after the nightly base, minutes were left). One made while the clock was ahead goes when a later one is
    there: no time that a person can name leads to it. What a restore of the service put aside goes with the same age: up to 0.26 it stayed
    for ever, and nothing named it. (those that went, the oldest that is left: the log before its start is of no use any more)."""
    for n, put in formers(root):
        if now - put.timestamp() > keep_days * 86400:
            shutil.rmtree(os.path.join(root, n), ignore_errors=True)
    every = bases(root)
    bs = [b for b in every if not clock.ahead(b.get("done_epoch"), now)]
    gone = []
    for b in every:
        if b not in bs and bs and number(bs[-1]) > number(b):
            shutil.rmtree(os.path.join(root, BASE_DIR, b["id"]), ignore_errors=True)
            gone.append(b["id"])
    for b, after in zip(bs, bs[1:]):
        if now - float(after.get("done_epoch") or 0) > keep_days * 86400:
            shutil.rmtree(os.path.join(root, BASE_DIR, b["id"]), ignore_errors=True)
            gone.append(b["id"])
    kept = [b for b in bs if b["id"] not in gone] or [b for b in every if b["id"] not in gone]
    return gone, kept[0] if kept else None


# ------------------------------------------------------------------------------------------ the engine and its archive
def room(p, ctx, need: int) -> None:
    """The engine that recovers runs beside the live one: the memory budget has to have it."""
    committed, budget = p.committed_memory(ctx), p.parse_size(ctx.p["memory_budget"])
    if committed + need > budget:
        raise PitrError(f"a recovery engine needs {p.fmt_bytes(need)}; {p.fmt_bytes(max(0, budget - committed))} of the memory budget is free")


def started_with(p, svc: dict) -> list[str]:
    """What the running engine was started with: it keeps those settings until it is started anew."""
    r = p.run(["docker", "inspect", "-f", "{{json .Config.Cmd}}", svc["container"]], check=False)
    with contextlib.suppress(ValueError):
        return json.loads(r.stdout or "[]") or []
    return []


def recreate(S, p, ctx, svc: dict) -> None:
    p.run(["docker", "stop", "-t", "120", svc["container"]], check=False)     # a clean shutdown, with all of it on the disk
    p.run(["docker", "rm", "-f", svc["container"]], check=False)
    S.start(p, ctx, svc["name"], wait=180)


def base_by_itself(p, name: str) -> str:
    """A base backup nobody waits for, in a unit of its own: that of a large database takes hours."""
    unit = f"paas-base-{name}"
    p.run(["systemd-run", f"--unit={unit}", "--collect", "--quiet", "--description", f"base backup of {name}",
           shutil.which("pctl") or "/usr/local/sbin/pctl", "service", "pitr", name, "base"], timeout=60)
    return unit


# ------------------------------------------------------------------------------------------ status
def reading(p, svc: dict, window_of) -> dict:
    root = mount(p, svc)
    du = shutil.disk_usage(root)
    return {"window": window_of(root), "disk": {"total": du.total, "free": du.free},
            "bases": [{k: b.get(k) for k in ("id", "done", "bytes", "seconds")} for b in bases(root)]}


def record(S, p, ctx) -> int:
    """Root, with the metrics: what each archive holds, every ten minutes."""
    n = 0
    for svc in S.all_services(ctx):
        archive = S.archive_of(svc)
        if not archive or not archive.on(svc) or svc.get("stopped"):
            continue
        with aside.part(p, ctx, f"the archive of {svc['name']}"):
            f = S.state_dir(ctx) / svc["name"] / READING
            if not clock.within((p.read_json(f, {}) or {}).get("t"), READ_EVERY):
                p.write_atomic(f, json.dumps({"t": p.now(), **reading(p, svc, archive.window)}))
                n += 1
    return n


def recorded(S, p, ctx, name: str) -> dict:
    rec = p.read_json(S.state_dir(ctx) / name / READING, {}) or {}
    if not clock.within(rec.get("t"), READ_FRESH):
        raise PitrError("the server's own reading of it, taken every ten minutes, is missing or old (systemctl status paas-metrics.timer)")
    return {k: rec[k] for k in ("window", "disk", "bases")}


def unknown_finding(st: dict) -> list[dict]:
    unknown = [st[k] for k in ("unread", "unasked") if st.get(k)]
    return [{"severity": "medium", "title": "Whether it can be restored to a moment is not known",
             "observations": unknown, "why": "What could not be read may be complete or may have stopped growing.",
             "action": f"sudo pctl service pitr {st['service']} on the server"}] if unknown else []


def hole_finding(st: dict, what: str) -> list[dict]:
    w, days = st.get("window") or {}, int(st.get("keep_days") or DEFAULT_KEEP_DAYS)
    if w.get("beyond"):                # up to 0.27 only a hole with a base backup after it was told, which is the one that no longer matters
        return [{"severity": "high", "title": "What is written now cannot be brought back to a moment",
                 "observations": [f"{what[0].lower()}{what[1:]} after {w['to']} is missing; what was written since, up to {w['beyond']}, leads nowhere without it"],
                 "why": "A restore replays the log from a base backup on, and never past a part that is lost. The nightly backup takes a new one by itself.",
                 "action": f"pctl service pitr {st['service']} base (a fresh base now: from then on every moment can be reached again)"}]
    if len(w.get("spans") or []) < 2:
        return []
    gaps = [f"nothing between {a['to']} and {b['from']}" for a, b in zip(w["spans"], w["spans"][1:])]
    return [{"severity": "high" if w["spans"][-1]["bases"] < 2 else "low", "title": "The point-in-time window has a hole",
             "observations": [*gaps[-3:], f"unbroken from {w['from']} to {w['to']}"],
             "why": f"{what} is missing there (archiving was off, or a file was lost). A restore reaches "
                    "only a time inside one of the unbroken spans.",
             "action": f"pctl service pitr {st['service']} base (a fresh base now; the hole ages out after {days} days)"}]


def room_finding(st: dict) -> list[dict]:
    w, disk, days = st.get("window") or {}, st.get("disk") or {}, int(st.get("keep_days") or DEFAULT_KEEP_DAYS)
    grown = int(w.get("bytes_a_day") or 0) * days
    left = grown - int(w.get("bytes") or 0)
    if not disk.get("total") or not (grown > 0.25 * disk["total"] or left > 0.8 * disk["free"]):
        return []
    return [{"severity": "high" if left > 0.8 * disk["free"] else "medium",
             "title": "The point-in-time archive will take much of the disk",
             "observations": [f"{int(w['bytes_a_day']) >> 20} MiB in the last day; {grown >> 30} GiB in the {days} days it keeps",
                              f"the disk has {disk['free'] >> 30} of {disk['total'] >> 30} GiB free",
                              *([f"{w['plain']} segments are not compressed"] if w.get("plain") and not st.get("compressing", True) else [])],
             "why": "The archive is on the disk the database itself writes to: when it is full, the database stops.",
             "action": f"pctl service pitr {st['service']} on --keep-days {max(1, days // 2)}"}]


def base_finding(st: dict, log: str) -> list[dict]:
    if st.get("unread"):
        return []                                     # nothing can be said of its base backups
    bs = [b for b in st.get("bases") or [] if not clock.ahead(b.get("done"))]
    if not bs:
        return [{"severity": "medium", "title": "No base backup for point-in-time recovery",
                 "observations": ["the archive has no finished base backup to replay it on"],
                 "why": f"Without a base backup the archived {log} cannot be replayed.",
                 "action": f"pctl service pitr {st['service']} base"}]
    if time.time() - parse_time(bs[-1]["done"]).timestamp() > 2 * 86400:
        return [{"severity": "medium", "title": "Base backup older than two days",
                 "observations": [f"newest base {bs[-1]['done']}"],
                 "why": "A restore replays everything since the base: the older it is, the longer a restore takes.",
                 "action": f"pctl service pitr {st['service']} base (the nightly backup takes one)"}]
    return []


# ------------------------------------------------------------------------------------------ copies beside the live ones
def remember_copy(S, p, ctx, name: str, database: str, of: str, kind: str) -> None:
    cur = S.load(ctx, name)
    copies = cur.setdefault("pitr", {}).setdefault("copies", [])
    if database not in {c["database"] for c in copies}:
        copies.append({"database": database, "of": of, "kind": kind, "ts": p.iso()})
    S.save(p, ctx, cur)


def droppable(svc: dict, copy: str, confirm: str) -> list[dict]:
    """The copies restores left in this service, when `copy` is one of them that may go."""
    copies = (svc.get("pitr") or {}).get("copies") or []
    if copy not in {c["database"] for c in copies}:
        raise PitrError(f"{copy} is not a database a restore made in {svc['name']}")
    if copy in (svc.get("databases") or {}):
        raise PitrError(f"{copy} is bound by an app")
    if confirm != copy:
        raise PitrError(f"type its name to confirm (--confirm {copy})")
    return copies
