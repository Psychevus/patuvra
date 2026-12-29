"""Point-in-time recovery for managed PostgreSQL services (docs/pitr.md).

Turned on per service (`pctl service pitr NAME on`): the engine archives every finished WAL segment (at least once a
minute while anything is written: archive_timeout) into a second volume of its own, `paas-svc-<name>-wal`, mounted
at /wal, and a base backup is taken now and then every night before the platform backup. That volume is labelled for
the nightly host backup, so the archive also leaves the host (restic).

Recovery never runs on the live engine. `pctl service pitr NAME restore --to TIME` rebuilds the service as it was at
TIME in a throw-away engine (its own volume, no network, the archive mounted read-only, archiving off), proves it
(every database's tables and rows, the last transaction replayed) and then, only when asked:

* `--database DB`: copies that database back into the live service beside the current one, as DB_at_<stamp>;
* `--database DB --replace --confirm DB`: the live DB becomes DB_before_<stamp> (kept, connections off) and the
  recovered copy takes its name. A failed copy puts everything back as it was.

The throw-away engine and its volume are removed afterwards (`--keep` leaves them for a look). The whole service, databases, roles
and all, comes back from its archive with `pctl service restore NAME --to latest|TIME` (svcrestore.py, by recover() below).

Every restore of the service begins a new archive, for PostgreSQL's numbering begins anew with it. The one before is put aside
inside the volume for as long as an archive is kept, and a restore finds by itself in which of them its TIME lies (archive_at)."""
from __future__ import annotations

import contextlib
import datetime as dt
import gzip
import json
import os
import re
import shutil
import struct
import subprocess
import time
import zlib
from pathlib import Path
import aside
import clock
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees

ARCHIVE_DIR, BASE_DIR, MOUNT = "archive", "base", "/wal"
ASIDE = "before-restore-"          # both of them as they were, inside the volume, when the service was restored from a backup (svcrestore.py)
# Segments are stored compressed: one that archive_timeout closes after a minute is 16 MiB of mostly zeros,
# and up to 0.25 an almost idle database wrote 22 GiB of them a day onto the disk it lives on (measured: 16 MiB become
# 17 KiB). A segment that is already archived (compressed, or plain by an earlier version) with the same content is
# success (a crash between the copy and Postgres noting it); a different one is a failure Postgres retries and reports,
# never an overwrite. The copy is synced before it appears under its real name, so a segment in the archive is complete.
ARCHIVE_COMMAND = ("if [ -f /wal/archive/%f.gz ]; then gzip -dc /wal/archive/%f.gz | cmp -s - %p; "
                   "elif [ -f /wal/archive/%f ]; then cmp -s %p /wal/archive/%f; "
                   "else gzip -1 -c %p > /wal/archive/.%f.tmp && sync /wal/archive/.%f.tmp && "
                   "mv /wal/archive/.%f.tmp /wal/archive/%f.gz; fi")
SETTINGS = {"archive_mode": "on", "archive_command": ARCHIVE_COMMAND, "archive_timeout": "60"}
HBA_LINE = "local   replication postgres                 trust"
WAL_RE = re.compile(r"^[0-9A-F]{24}(\.partial)?(\.gz)?$")
BACKUP_FILE_RE = re.compile(r"^[0-9A-F]{24}\.[0-9A-F]{8}\.backup(\.gz)?$")
BASE_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z$")
DB_RE = re.compile(r"^[a-z][a-z0-9_]{0,40}$")
DEFAULT_KEEP_DAYS, MAX_KEEP_DAYS = 7, 35


class PitrError(Exception):
    pass


def restore_command(archive: str) -> str:
    """How a recovering engine reads the archive: a compressed segment, or a plain one of an earlier version."""
    return f"if [ -f {archive}/%f.gz ]; then gzip -dc {archive}/%f.gz > %p; else cp {archive}/%f %p; fi"


def volume(name: str) -> str:
    return f"paas-svc-{name}-wal"


def on(svc: dict) -> bool:
    return bool((svc.get("pitr") or {}).get("on")) and svc.get("kind") == "postgres"


def run_extra(svc: dict) -> tuple[list[str], dict]:
    """What the engine's container gets when PITR is on: the archive volume and the archiving settings."""
    if not on(svc):
        return [], {}
    return ["-v", f"{volume(svc['name'])}:{MOUNT}"], dict(SETTINGS)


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


# ------------------------------------------------------------------------------------------ the archive on disk
def _mount(p, svc: dict) -> str:
    info = json.loads(p.run(["docker", "volume", "inspect", volume(svc["name"])]).stdout)[0]
    labels = info.get("Labels") or {}
    if labels.get("paas.service-name") != svc["name"]:
        raise PitrError(f"volume {volume(svc['name'])} does not belong to service {svc['name']}")
    return info["Mountpoint"]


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


def segments(root: str) -> list[tuple[str, float, int]]:
    out = []
    d = os.path.join(root, ARCHIVE_DIR)
    with contextlib.suppress(FileNotFoundError):
        for e in os.scandir(d):
            if WAL_RE.match(e.name) and e.is_file(follow_symlinks=False):
                st = e.stat(follow_symlinks=False)
                out.append((e.name, st.st_mtime, st.st_size))
    return sorted(out)


def system_of(root: str) -> str | None:
    """The number PostgreSQL gave the cluster that writes this archive: its newest base backup names it, and so does the first page
    of every segment (a base of 0.26 does not, and after a restore the first one takes its time). A cluster that was restored
    from a backup or made anew has another one, and gives its segments the names of the last one's."""
    if (bs := bases(root)[-1:]) and bs[0].get("system"):
        return str(bs[0]["system"])
    for name, _, _ in segments(root)[-1:]:
        with contextlib.suppress(OSError, EOFError, zlib.error, struct.error), \
                os.fdopen(os.open(os.path.join(root, ARCHIVE_DIR, name), os.O_RDONLY | os.O_NOFOLLOW), "rb") as f:
            page = (gzip.GzipFile(fileobj=f) if name.endswith(".gz") else f).read(32)
            return str(struct.unpack_from("<Q", page, 24)[0])
    return None


def set_aside(svcmod, p, svc: dict) -> str | None:
    """Another cluster archives into this volume from now on: what is there goes into a folder of its own, for as long as an archive is
    kept (prune). That folder's name, or None: there was nothing."""
    old, uid = f"{ASIDE}{stamp()}", svcmod.CATALOG["postgres"]["uid"]
    r = p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--user", f"{uid}:{uid}", "--cap-drop", "ALL", "-v", f"{volume(svc['name'])}:/w",
               "--entrypoint", "sh", svc["image"], "-c",
               f"cd /w && if [ -n \"$(ls -A {ARCHIVE_DIR} {BASE_DIR} | grep -v ':$' | head -1)\" ]; then mkdir {old} && "
               f"mv {ARCHIVE_DIR} {BASE_DIR} {old}/ && mkdir {ARCHIVE_DIR} {BASE_DIR} && echo moved; fi"])
    return old if "moved" in (r.stdout or "") else None


def _put_aside(folder: str) -> dt.datetime | None:
    with contextlib.suppress(ValueError):
        if folder.startswith(ASIDE):
            return dt.datetime.strptime(folder.removeprefix(ASIDE), "%Y%m%dT%H%M%SZ").replace(tzinfo=dt.timezone.utc)
    return None


def formers(root: str) -> list[tuple[str, dt.datetime]]:
    """The archives of this service before each of its restores, oldest first: the folder, and when it was put aside."""
    out = []
    with contextlib.suppress(FileNotFoundError):
        out = [(e.name, at) for e in os.scandir(root) if (at := _put_aside(e.name)) and e.is_dir(follow_symlinks=False)]
    return sorted(out, key=lambda x: x[1])


def archive_at(root: str, target: dt.datetime) -> str:
    """The folder of the archive that was being written at `target` ("" for the one in use). Up to 0.26 no command read one that a
    restore had put aside: the days before it were out of reach, although they were there."""
    return next((name for name, until in formers(root) if target <= until), "")


def cleanup_names(names: list[str], keep_from: str) -> list[str]:
    """Archive files older than `keep_from` (a WAL file name), compared on log and segment like pg_archivecleanup:
    the timeline is not part of the order. Timeline history files are always kept."""
    if not WAL_RE.match(keep_from or ""):
        return []
    cut = keep_from[8:24]
    return [n for n in names if (WAL_RE.match(n) or BACKUP_FILE_RE.match(n)) and n[8:24] < cut]


def prune(root: str, keep_days: int, now: float | None = None) -> dict:
    """Base backups older than keep_days (the newest always stays), then the archive older than the oldest kept base. One
    made while the clock was ahead goes when a later one is there: no time that a person can name leads to it. What a
    restore of the service put aside goes with the same age: up to 0.26 it stayed for ever, and nothing named it."""
    now = time.time() if now is None else now
    for n, put in formers(root):
        if now - put.timestamp() > keep_days * 86400:
            shutil.rmtree(os.path.join(root, n), ignore_errors=True)
    every = bases(root)
    bs = [b for b in every if not clock.ahead(b.get("done_epoch"), now)]
    gone = []
    for b in every:
        if b not in bs and bs and seg_number(bs[-1]["start_wal"]) > seg_number(b["start_wal"]):
            shutil.rmtree(os.path.join(root, BASE_DIR, b["id"]), ignore_errors=True)
            gone.append(b["id"])
    for b in bs[:-1]:
        if now - float(b.get("done_epoch") or 0) > keep_days * 86400:
            shutil.rmtree(os.path.join(root, BASE_DIR, b["id"]), ignore_errors=True)
            gone.append(b["id"])
    kept = [b for b in bs if b["id"] not in gone] or [b for b in every if b["id"] not in gone]
    removed = []
    if kept:
        arch = os.path.join(root, ARCHIVE_DIR)
        with contextlib.suppress(FileNotFoundError):
            for n in cleanup_names(sorted(os.listdir(arch)), kept[0].get("start_wal", "")):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(os.path.join(arch, n))
                    removed.append(n)
    return {"bases_removed": gone, "segments_removed": len(removed)}


def seg_number(name: str) -> int:
    """A segment's place in the WAL (16 MiB segments), without its timeline."""
    return int(name[8:16], 16) * 256 + int(name[16:24], 16)


def spans(root: str) -> list[dict]:
    """The spans of time a restore can reach, oldest first: each from the end of a base backup to the last segment that
    follows its start without a gap. Until 0.25 the window ran from the oldest base to the newest segment whatever was
    missing between them: archiving off for an hour, or one lost segment, and it promised times that nothing can
    bring back."""
    at: dict[int, float] = {}
    for name, mtime, _ in segments(root):
        at[seg_number(name)] = max(mtime, at.get(seg_number(name), 0))
    out: list[dict] = []
    for b in bases(root):
        if clock.ahead(b.get("done_epoch")):
            continue                                  # made while the clock was ahead
        done, last = float(b.get("done_epoch") or 0), None
        n = seg_number(b["start_wal"]) if WAL_RE.match(str(b.get("start_wal"))) else -1
        if out and out[-1]["_last"] is not None and n <= out[-1]["_last"] + 1:
            last = out[-1]["_last"]                   # on the same unbroken run as the base before it
        else:
            while n in at:
                last, n = n, n + 1
        end = max(done, at[last]) if last is not None else done       # a base holds the WAL written during it
        if out and last is not None and out[-1]["_last"] == last:
            out[-1].update(bases=out[-1]["bases"] + 1, to_epoch=max(out[-1]["to_epoch"], end))
        else:
            out.append({"from_epoch": done, "to_epoch": end, "bases": 1, "_last": last})
    for s in out:
        s.pop("_last")
        s.update({"from": iso(_at(s["from_epoch"])), "to": iso(_at(s["to_epoch"]))})
    return out


def _at(epoch: float) -> dt.datetime:
    return dt.datetime.fromtimestamp(epoch, dt.timezone.utc)


def window(root: str) -> dict:
    """What a restore can reach (plus whatever the live engine has not archived yet, which only the live engine has):
    "from" and "to" of the newest span, and every span when there are holes. The archive's size, and what it grew by in
    a day. "before": the spans of the archives that restores of the service put aside."""
    bs, segs, sp = bases(root), segments(root), spans(root)
    day = [s for s in segs if s[1] > time.time() - 86400]
    old = [os.path.join(root, name) for name, _ in formers(root)]
    was = [{k: x[k] for k in ("from", "to", "bases")} for d in old for x in spans(d)]
    return {"from": sp[-1]["from"] if sp else None, "to": sp[-1]["to"] if sp else None,
            "bases": len(bs), "segments": len(segs),
            "bytes": sum(s[2] for d in (root, *old) for s in segments(d)) + sum(int(b.get("bytes") or 0) for d in (root, *old) for b in bases(d)),
            "bytes_a_day": sum(s[2] for s in day), "plain": sum(1 for s in segs if not s[0].endswith(".gz")),
            **({"spans": [{k: x[k] for k in ("from", "to", "bases")} for x in sp]} if len(sp) > 1 else {}), **({"before": was} if was else {})}


# ------------------------------------------------------------------------------------------ turn on / off
def enable(svcmod, p, ctx, name: str, keep_days: int | None = None, who: str = "cli") -> dict:
    """Turn it on, change `keep_days`, or have the engine archive the way this version does. Repeating it is free: the engine
    is restarted only when its settings differ, and a base younger than a day is kept."""
    svc = svcmod.load(ctx, name)
    if not svc:
        raise PitrError(f"no service {name!r}")
    keep_days = (svc.get("pitr") or {}).get("keep_days") or DEFAULT_KEEP_DAYS if keep_days is None else keep_days
    if svc["kind"] != "postgres":
        raise PitrError("point-in-time recovery is for postgres services (a Supabase plane is restored from its backups)")
    if not isinstance(keep_days, int) or not 1 <= keep_days <= MAX_KEEP_DAYS:
        raise PitrError(f"--keep-days: 1 to {MAX_KEEP_DAYS}")
    if svc.get("stopped"):
        raise PitrError(f"{name} is stopped: start it first")
    if p.run(["docker", "inspect", "-f", "{{.State.Running}}", svc["container"]], check=False).stdout.strip() != "true":
        svcmod.start(p, ctx, name, wait=180)         # this command was cut off between the old container and the new one (R14-316)
    vol = init_volume(svcmod, p, name, svc["image"])
    _hba(svcmod, p, svc)
    was = svc.get("pitr") or {}
    if not was.get("on") and (left := system_of(_mount(p, svc))) and left != svcmod._exec(p, svc, "SELECT system_identifier FROM pg_control_system();").strip():
        set_aside(svcmod, p, svc)                   # of a service of this name that is gone: the engine may not write over its segments
    svc["pitr"] = {**({k: was[k] for k in ("copies", "last_base") if k in was}), "on": True, "keep_days": keep_days,
                   "since": was.get("since") if was.get("on") and was.get("since") else p.iso(), "by": who}
    svcmod.save(p, ctx, svc)
    restarted = not was.get("on") or not _archives_as_now(p, svc)
    if restarted:
        _recreate(svcmod, p, ctx, svc)              # the archive settings need a restart: a clean shutdown, seconds
    bs = bases(_mount(p, svc))
    fresh = not restarted and bs and clock.within(bs[-1].get("done_epoch"), 86400)
    first = {"id": bs[-1]["id"], "kept": True} if fresh else base_backup(svcmod, p, ctx, name)   # only keep_days changed
    ctx.event("service.pitr_on", service=name, keep_days=keep_days, restarted=restarted, by=who)
    return {"service": name, "on": True, "keep_days": keep_days, "restarted": restarted, "base": first,
            "volume": vol}


def init_volume(svcmod, p, name: str, image: str) -> str:
    """The archive volume, labelled for the host backup, with its two folders owned by the engine's uid."""
    vol = volume(name)
    if p.run(["docker", "volume", "inspect", vol], check=False).returncode != 0:
        p.run(["docker", "volume", "create", "--label", "paas.platform=true", "--label", "paas.stateful=postgres-wal",
               "--label", f"paas.service-name={name}", "--label", "paas.backup=true", vol])
    uid = svcmod.CATALOG["postgres"]["uid"]
    p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE",
           "--cap-add", "FOWNER", "-v", f"{vol}:/w", "--entrypoint", "sh", image, "-c",
           f"mkdir -p /w/{ARCHIVE_DIR} /w/{BASE_DIR} && chown {uid}:{uid} /w /w/{ARCHIVE_DIR} /w/{BASE_DIR} && chmod 700 /w"])
    return vol


def disable(svcmod, p, ctx, name: str, who: str = "cli") -> dict:
    svc = svcmod.load(ctx, name)
    if not svc or not on(svc) and not _archives_as_now(p, svc):       # said and not done: a run that was cut off
        raise PitrError(f"{name}: point-in-time recovery is not on")
    svc["pitr"] = {**(svc.get("pitr") or {}), "on": False, "off_since": p.iso(), "off_by": who}
    svcmod.save(p, ctx, svc)
    _recreate(svcmod, p, ctx, svc)
    ctx.event("service.pitr_off", service=name, by=who)
    return {"service": name, "on": False, "volume_kept": volume(name),
            "note": f"the archive stays in {volume(name)} until you remove the volume; nightly backups still cover the service"}


def _container_cmd(p, svc: dict) -> list[str]:
    r = p.run(["docker", "inspect", "-f", "{{json .Config.Cmd}}", svc["container"]], check=False)
    with contextlib.suppress(ValueError):
        return json.loads(r.stdout or "[]") or []
    return []


def _archives_as_now(p, svc: dict) -> bool:
    """Whether the running engine archives with this version's command (an engine keeps the settings it started with)."""
    return f"archive_command={ARCHIVE_COMMAND}" in _container_cmd(p, svc)


def _recreate(svcmod, p, ctx, svc: dict) -> None:
    p.run(["docker", "stop", "-t", "120", svc["container"]], check=False)     # a clean shutdown checkpoint
    p.run(["docker", "rm", "-f", svc["container"]], check=False)
    svcmod.start(p, ctx, svc["name"], wait=180)


def _hba(svcmod, p, svc: dict) -> None:
    """pg_basebackup speaks the replication protocol over the local socket; app roles never get it."""
    data = svcmod.CATALOG["postgres"]["data"]
    p.run(["docker", "exec", "-u", str(svcmod.CATALOG["postgres"]["uid"]), svc["container"], "sh", "-c",
           f"grep -q '^local[[:space:]]*replication[[:space:]]*postgres' {data}/pg_hba.conf || "
           f"sed -i '1a {HBA_LINE}' {data}/pg_hba.conf"])
    svcmod._exec(p, svc, "SELECT pg_reload_conf();")


# ------------------------------------------------------------------------------------------ base backups
def unpack_base_sh(bdir: str, data: str) -> str:
    """The shell line that unpacks base backup BDIR into the data directory DATA.

    A base made with "-X stream" keeps the WAL written during it in pg_wal.tar.gz, beside base.tar.gz rather
    than inside it: unpacked into pg_wal, it makes the base consistent without the archive, as "-X fetch" did."""
    return (f"tar -xzf {bdir}/base.tar.gz -C {data} && "
            f"if [ -f {bdir}/pg_wal.tar.gz ]; then tar -xzf {bdir}/pg_wal.tar.gz -C {data}/pg_wal; fi")


def base_backup(svcmod, p, ctx, name: str) -> dict:
    svc = svcmod.load(ctx, name)
    if not svc or not on(svc):
        raise PitrError(f"{name}: point-in-time recovery is not on (pctl service pitr {name} on)")
    t0, at, there = time.time(), dt.datetime.now(dt.timezone.utc), os.path.join(_mount(p, svc), BASE_DIR)
    while os.path.lexists(os.path.join(there, sid := stamp(at))):     # two within one second, or a clock that was set back: the
        at += dt.timedelta(seconds=1)                                 # second one failed, and took the first one away with it
    start_wal, _, system = svcmod._exec(p, svc, "SELECT pg_walfile_name(pg_current_wal_lsn()), (SELECT system_identifier FROM pg_control_system());"
                                        ).strip().partition("\t")
    dest = f"{MOUNT}/{BASE_DIR}/{sid}"
    # "-X fetch" (up to 0.21.0) fetched the WAL written during the backup at its end, which PostgreSQL may have
    # removed by then (no wal_keep_size, no slot): measured, a base backup of 192 MiB failed while the database kept
    # writing. "-X stream" streams it alongside through a temporary replication slot, which holds it (up to
    # max_slot_wal_keep_size, 1 GiB, written during the backup). The restore still replays from the archive.
    r = p.run(["docker", "exec", svc["container"], "pg_basebackup", "-h", "/var/run/postgresql", "-U", "postgres",
               "-D", dest, "-Ft", "-z", "-X", "stream", "--checkpoint=fast", "--no-password",
               "-l", f"paas {sid}"], check=False, timeout=6 * 3600)
    if r.returncode != 0:
        p.run(["docker", "exec", svc["container"], "rm", "-rf", dest], check=False)
        ctx.event("service.pitr_failed", service=name, stage="base", error=(r.stderr or "")[-300:])
        raise PitrError(f"{name}: base backup failed: {(r.stderr or '').strip()[-300:]}")
    svcmod._exec(p, svc, "SELECT pg_switch_wal();")   # the base's end reaches the archive now, not in a minute
    done = dt.datetime.now(dt.timezone.utc)
    size: int | None = 0
    try:                         # a size that could not be read is unknown (None), never 0 bytes
        for f in os.scandir(os.path.join(there, sid)):
            size += f.stat(follow_symlinks=False).st_size
    except Exception:  # noqa: BLE001 - shown only; the backup itself succeeded
        size = None
    rec = {"start_wal": start_wal, "system": system or None, "done": iso(done), "done_epoch": done.timestamp(), "bytes": size,
           "seconds": round(time.time() - t0, 1), "version": svc.get("version")}
    p.run(["docker", "exec", "-i", svc["container"], "sh", "-c", f"cat > {dest}/backup.json.tmp && mv {dest}/backup.json.tmp "
           f"{dest}/backup.json"], input=json.dumps(rec))
    svc = svcmod.load(ctx, name)
    svc["pitr"]["last_base"] = {"id": sid, **rec}
    svcmod.save(p, ctx, svc)
    return {"id": sid, **rec}


def base_by_itself(p, name: str) -> str:
    """A base backup nobody waits for, in a unit of its own: that of a large database takes hours."""
    unit = f"paas-base-{name}"
    p.run(["systemd-run", f"--unit={unit}", "--collect", "--quiet", "--description", f"base backup of {name}",
           shutil.which("pctl") or "/usr/local/sbin/pctl", "service", "pitr", name, "base"], timeout=60)
    return unit


def maintain(svcmod, p, ctx, name: str, max_age_h: float = 20) -> dict:
    """Nightly, before the host backup: a new base backup when the newest is older than max_age_h, then pruning."""
    svc = svcmod.load(ctx, name)
    if not svc or not on(svc) or svc.get("stopped"):
        return {"skipped": True}
    root = _mount(p, svc)
    bs = bases(root)
    made = None
    if not bs or not clock.within(bs[-1].get("done_epoch"), max_age_h * 3600):
        made = base_backup(svcmod, p, ctx, name)
    if why := clock.doubt(p, ctx):                    # by such a clock every base but this one is too old
        return {"base": made, "kept_all": why}
    pr = prune(root, int(svc["pitr"].get("keep_days") or DEFAULT_KEEP_DAYS))
    return {"base": made, **pr, "compressed": _compress_plain(p, svc) if window(root)["plain"] else 0}


def _compress_plain(p, svc: dict) -> int:
    """Segments an engine of 0.25 or earlier archives plain (until it is restarted), compressed where they are, each
    keeping its time. Not the newest ones: that engine may still compare them."""
    sh = ("cd /wal/archive && find . -maxdepth 1 -type f -mmin +10 -name '[0-9A-F]*' ! -name '*.gz' ! -name '*.history' | while read f; do "
          "f=${f#./}; gzip -1 -c \"$f\" > \".$f.gz.tmp\" && sync \".$f.gz.tmp\" && touch -r \"$f\" \".$f.gz.tmp\" && "
          "mv \".$f.gz.tmp\" \"$f.gz\" && rm -f \"$f\" && echo x; done")
    r = p.run(["docker", "exec", svc["container"], "sh", "-c", sh], check=False, timeout=3600)
    return (r.stdout or "").count("x")


# ------------------------------------------------------------------------------------------ status
ARCHIVER_SQL = ("SELECT json_build_object('archived', archived_count, 'last_archived', last_archived_wal, "
                "'last_archived_time', last_archived_time, 'failed', failed_count, 'last_failed', last_failed_wal, "
                "'last_failed_time', last_failed_time) FROM pg_stat_archiver;")


READING = "pitr-info.json"             # root's reading of an archive, for Bridge, whose user cannot open the volume (state_dir/NAME/)
READ_EVERY, READ_FRESH = 600, 3600


def _reading(p, svc: dict) -> dict:
    root = _mount(p, svc)
    du = shutil.disk_usage(root)
    return {"window": window(root), "disk": {"total": du.total, "free": du.free},
            "bases": [{k: b.get(k) for k in ("id", "done", "bytes", "seconds")} for b in bases(root)]}


def record(svcmod, p, ctx) -> int:
    """Root, with the metrics: what each archive holds, every ten minutes."""
    n = 0
    for svc in svcmod.all_services(ctx):
        if not on(svc) or svc.get("stopped"):
            continue
        with aside.part(p, ctx, f"the archive of {svc['name']}"):
            f = svcmod.state_dir(ctx) / svc["name"] / READING
            if not clock.within((p.read_json(f, {}) or {}).get("t"), READ_EVERY):
                p.write_atomic(f, json.dumps({"t": p.now(), **_reading(p, svc)}))
                n += 1
    return n


def _recorded(svcmod, p, ctx, name: str) -> dict:
    rec = p.read_json(svcmod.state_dir(ctx) / name / READING, {}) or {}
    if not clock.within(rec.get("t"), READ_FRESH):
        raise PitrError("the server's own reading of it, taken every ten minutes, is missing or old (systemctl status paas-metrics.timer)")
    return {k: rec[k] for k in ("window", "disk", "bases")}


def status(svcmod, p, ctx, name: str) -> dict:
    """What cannot be read is said to be unknown: up to 0.26 Bridge, whose user cannot open the archive, told of every database
    with an archive that it had no base backup, and that recovery to a moment was off."""
    svc = svcmod.load(ctx, name)
    if not svc:
        raise PitrError(f"no service {name!r}")
    out = {"service": name, "on": on(svc), **{k: (svc.get("pitr") or {}).get(k) for k in ("keep_days", "since")}}
    if not on(svc):
        return out
    try:
        out.update(_recorded(svcmod, p, ctx, name) if p.in_broker() else _reading(p, svc))
    except Exception as e:  # noqa: BLE001
        out["unread"] = f"the archive: {str(e).strip()[:200] or type(e).__name__}"
    try:
        out["archiver"] = json.loads(svcmod._exec(p, svc, ARCHIVER_SQL).strip())
        out["compressing"] = _archives_as_now(p, svc)
    except Exception as e:  # noqa: BLE001
        out["unasked"] = f"the engine: {str(e).strip()[:200] or type(e).__name__}"
    out["findings"] = findings(out)
    return out


def findings(st: dict) -> list[dict]:
    out = []
    if not st.get("on"):
        return out
    if unknown := [st[k] for k in ("unread", "unasked") if st.get(k)]:
        out.append({"severity": "medium", "title": "Whether it can be restored to a moment is not known",
                    "observations": unknown, "why": "What could not be read may be complete or may have stopped growing.",
                    "action": f"sudo pctl service pitr {st['service']} on the server"})
    a = st.get("archiver") or {}
    if a.get("last_failed_time") and (not a.get("last_archived_time") or a["last_failed_time"] > a["last_archived_time"]):
        out.append({"severity": "high", "title": "WAL archiving is failing",
                    "observations": [f"last failure {a['last_failed_time']} on {a.get('last_failed')}"],
                    "why": "Point-in-time recovery stops at the last archived segment, and the engine keeps every "
                           "unarchived segment on its own disk until archiving works again.",
                    "action": f"pctl service pitr {st['service']} (status); check the free space of the volume"})
    w, disk = st.get("window") or {}, st.get("disk") or {}
    keep = int(st.get("keep_days") or DEFAULT_KEEP_DAYS)
    if len(w.get("spans") or []) > 1:
        gaps = [f"nothing between {a['to']} and {b['from']}" for a, b in zip(w["spans"], w["spans"][1:])]
        out.append({"severity": "high" if w["spans"][-1]["bases"] < 2 else "low", "title": "The point-in-time window has a hole",
                    "observations": [*gaps[-3:], f"unbroken from {w['from']} to {w['to']}"],
                    "why": "A segment of the archive is missing there (archiving was off, or a file was lost). A restore reaches "
                           "only a time inside one of the unbroken spans.",
                    "action": f"pctl service pitr {st['service']} base (a fresh base now; the hole ages out after {keep} days)"})
    grown = int(w.get("bytes_a_day") or 0) * keep
    if disk.get("total") and (grown > 0.25 * disk["total"] or grown - int(w.get("bytes") or 0) > 0.8 * disk["free"]):
        out.append({"severity": "high" if grown - int(w.get("bytes") or 0) > 0.8 * disk["free"] else "medium",
                    "title": "The point-in-time archive will take much of the disk",
                    "observations": [f"{int(w['bytes_a_day']) >> 20} MiB in the last day; {grown >> 30} GiB in the {keep} days it keeps",
                                     f"the disk has {disk['free'] >> 30} of {disk['total'] >> 30} GiB free",
                                     *([f"{w['plain']} segments are not compressed"] if w.get("plain") and not st.get("compressing", True) else [])],
                    "why": "The archive is on the disk the database itself writes to: when it is full, the database stops.",
                    "action": f"pctl service pitr {st['service']} on --keep-days {max(1, keep // 2)}"})
    if st.get("compressing") is False:
        out.append({"severity": "medium", "title": "The engine still archives without compression",
                    "observations": ["it runs with the settings of an earlier version until it is restarted"],
                    "why": "An almost idle database then writes about 22 GiB of archive a day; compressed, less than 100 MiB.",
                    "action": f"pctl service pitr {st['service']} on --keep-days {keep} (restarts the engine: seconds)"})
    bs = [b for b in st.get("bases") or [] if not clock.ahead(b.get("done"))]
    if st.get("unread"):
        pass                                          # nothing can be said of its base backups
    elif not bs:
        out.append({"severity": "medium", "title": "No base backup for point-in-time recovery",
                    "observations": ["the archive has no finished base backup to replay it on"],
                    "why": "Without a base backup the archived WAL cannot be replayed.",
                    "action": f"pctl service pitr {st['service']} base"})
    elif bs and time.time() - dt.datetime.fromisoformat(bs[-1]["done"].replace("Z", "+00:00")).timestamp() > 2 * 86400:
        out.append({"severity": "medium", "title": "Base backup older than two days",
                    "observations": [f"newest base {bs[-1]['done']}"],
                    "why": "A restore replays every segment since the base: the older it is, the longer a restore takes.",
                    "action": f"pctl service pitr {st['service']} base (the nightly backup takes one)"})
    return out


# ------------------------------------------------------------------------------------------ restore
def reachable(root: str, target: dt.datetime) -> dict:
    """The unbroken span that holds `target`; what the archive does hold when none does."""
    sp, t = spans(root), target.timestamp()
    for s in reversed(sp):
        if s["from_epoch"] <= t + 1 and t <= s["to_epoch"] + 1:          # times are given in whole seconds
            return s
    if not sp:
        raise PitrError("there is no finished base backup to start from; take one: pctl service pitr NAME base")
    if t < sp[0]["from_epoch"]:
        raise PitrError(f"no base backup finished before {iso(target)}; the earliest point is {sp[0]['from']}")
    if t > sp[-1]["to_epoch"]:
        raise PitrError(f"the archive ends at {sp[-1]['to']}, before {iso(target)} (the live engine archives a segment at least "
                        "once a minute while anything is written)")
    raise PitrError(f"the archive has a hole at {iso(target)}: it can bring back " + ", ".join(f"{s['from']} to {s['to']}" for s in sp[-4:]))


def _archive_up_to(svcmod, p, svc: dict, root: str, target: dt.datetime, wait: int = 30) -> None:
    """A time the archive does not reach yet, while the engine runs: what it holds is archived now, not in a minute."""
    sp = spans(root)
    if not sp or target.timestamp() <= sp[-1]["to_epoch"] or not p.container_running(svc["container"]):
        return
    with contextlib.suppress(p.PctlError, OSError, subprocess.SubprocessError):    # a stopped engine has nothing more to give
        svcmod._exec(p, svc, "SELECT pg_logical_emit_message(true, 'paas', 'pitr'); SELECT pg_switch_wal();")
        end = time.time() + wait
        while time.time() < end and spans(root)[-1]["to_epoch"] < target.timestamp():
            time.sleep(0.5)


def _recovered(svcmod, p, eng: dict, deadline: float) -> bool:
    """Wait for the recovering engine to finish. False: it read the whole archive without meeting the time asked for."""
    tname = eng["container"]
    while True:
        running = p.run(["docker", "inspect", "-f", "{{.State.Running}}", tname], check=False).stdout.strip()
        if running != "true":
            log = p.run(["docker", "logs", "--tail", "40", tname], check=False)
            text = (log.stdout or "") + (log.stderr or "")
            if "recovery ended before configured recovery target was reached" in text:
                return False
            key = [ln for ln in text.splitlines() if re.search(r"\b(FATAL|PANIC|ERROR):", ln)] or text.strip().splitlines()[-4:]
            raise PitrError("the recovery engine stopped: " + " | ".join(key[-4:])[-600:])
        with contextlib.suppress(p.PctlError, OSError, subprocess.SubprocessError):       # not accepting connections yet
            if svcmod._exec(p, eng, "SELECT pg_is_in_recovery();", timeout=20).strip() == "f":
                return True
        if time.time() > deadline:
            raise PitrError("recovery did not finish in time")
        time.sleep(1)


# what a damaged engine still has of its last minute: the archive gets a segment when it is full or a minute old. PostgreSQL checks
# every record it replays, and stops where one is torn
TAIL_SH = ("for f in /old/pg_wal/*; do n=${{f##*/}}; case $n in *[!0-9A-F]*) continue;; esac; "
           "[ ${{#n}} = 24 ] && [ ! -e {at}/$n.gz ] && [ ! -e {at}/$n ] && {{ cp \"$f\" {to}/ || rm -f {to}/$n; }}; done; ")


def starts(root: str, span: dict, target: dt.datetime | None = None) -> list[dict]:
    """The base backups `target` (None: the end of `span`) can be reached from, the nearest first."""
    end = iso(target) if target else "9"
    return [b for b in reversed(bases(root)) if span["from_epoch"] <= float(b.get("done_epoch") or 0) and str(b.get("done")) <= end and
            not clock.ahead(b.get("done_epoch"))]


def recover(svcmod, p, svc: dict, folder: str, target: dt.datetime | None, vol: str, labels: list[str], run: list[str],
            timeout: int, listen: str = "", tail: str | None = None) -> dict:
    """The service as it was at `target`, or at the very end of what there is (None), in the new volume `vol`: a base backup and what the
    archive in `folder` holds after it, replayed by the engine that `run` describes. It has no network and archives nothing, and the
    archive is read-only for it. `tail`: the volume of an engine that is damaged, for what never reached the archive. A base that
    cannot be read is not the end: the one before it gives the same after a longer replay."""
    import making
    root = os.path.join(_mount(p, svc), folder)
    span = reachable(root, target) if target else (spans(root) or [None])[-1]
    if not span:
        raise PitrError("there is no finished base backup to start from")
    deadline, bad = time.time() + timeout, []
    near = starts(root, span, target)[:3]
    for base in near:
        try:
            got = _replay(svcmod, p, svc, folder, base, target, vol, labels, run, deadline, listen, tail)
            return {"base": base["id"], "base_done": base["done"], **got, "span": span, **({"unusable": bad} if bad else {})}
        except (PitrError, p.PctlError) as e:
            if base is near[-1] or time.time() > deadline:
                raise
            bad.append(f"the base backup {base['id']}: {str(e).strip()[-200:]}")
            making.remove(p, [run[run.index("--name") + 1]], [vol])
    raise PitrError(f"no base backup finished before {iso(target)}" if target else "there is no finished base backup to start from")


def _replay(svcmod, p, svc: dict, folder: str, base: dict, target: dt.datetime | None, vol: str, labels: list[str], run: list[str],
            deadline: float, listen: str, tail: str | None) -> dict:
    cat, tname = svcmod.CATALOG["postgres"], run[run.index("--name") + 1]
    uid, data, at = cat["uid"], cat["data"], os.path.join(MOUNT, folder, ARCHIVE_DIR)
    mounts = ["-v", f"{vol}:{data}", "-v", f"{volume(svc['name'])}:{MOUNT}:ro"]
    p.run(["docker", "volume", "create", *labels, vol])
    p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "-v", f"{vol}:/d",
           "--entrypoint", "chown", svc["image"], f"{uid}:{uid}", "/d"])
    p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--user", f"{uid}:{uid}", "--cap-drop", "ALL", *mounts,
           *(["-v", f"{tail}:/old:ro"] if tail else []), "--entrypoint", "sh", svc["image"], "-c",
           f"chmod 700 {data} && {unpack_base_sh(os.path.join(MOUNT, folder, BASE_DIR, base['id']), data)} && {{ "
           f"{TAIL_SH.format(at=at, to=data + '/pg_wal') if tail else ''}touch {data}/recovery.signal && rm -f {data}/postmaster.pid; }}"],
          timeout=6 * 3600)
    # connections: never fewer than the engine had that wrote this WAL (standby.start_recovering_engine), whatever it was resized to since
    settings = {**svcmod.pg_settings(svcmod.mb(p, svc["memory"]), svc.get("planner")), "max_connections": "100",
                "archive_mode": "off", "listen_addresses": listen, "restore_command": restore_command(at)}
    until = {"recovery_target_time": target.strftime("%Y-%m-%d %H:%M:%S+00"), "recovery_target_action": "promote",
             "recovery_target_inclusive": "true"} if target else {}
    run = [*run, "--tmpfs", f"/var/run/postgresql:uid={uid},gid={uid},mode=0700", "--shm-size", "64m", *mounts, svc["image"], "postgres"]
    eng = {"name": svc["name"], "container": tname, "kind": "postgres"}
    args = lambda s: [x for k, v in s.items() for x in ("-c", f"{k}={v}")]  # noqa: E731
    p.run([*run, *args(settings | until)])
    past = False
    if not _recovered(svcmod, p, eng, deadline):
        # PostgreSQL stops at the first commit after the time asked for, and there is none: nothing was written between
        # that time and the end of the archive, which reaches past it (reachable). The end is that state.
        past = True
        p.run(["docker", "rm", "-f", tname], check=False)
        p.run([*run, *args(settings)])
        if not _recovered(svcmod, p, eng, deadline):
            raise PitrError(f"the archive ends before {iso(target)}")
    last = svcmod._exec(p, eng, "SELECT coalesce(to_char(pg_last_xact_replay_timestamp() AT TIME ZONE 'UTC', "
                                "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), '')").strip() or None
    if last and target and parse_time(last) > target + dt.timedelta(seconds=1):
        raise PitrError(f"the recovery went past {iso(target)}, to {last}: nothing was copied")
    return {"replayed_until": last, "past_the_target": past}


def restore(svcmod, p, ctx, name: str, to: str, database: str | None = None, replace: bool = False,
            confirm: str = "", keep: bool = False, who: str = "cli", timeout: int = 3 * 3600,
            schema_changed_ok: bool = False) -> dict:
    left = [r for r in resume(svcmod, p, ctx, name) if r["result"] in ("pending", "unsettled")]
    if left and database is not None:
        # 0.20 stopped only for a "pending" journal; an "unsettled" one (the catalog contradicts it, a person has
        # to look) let a new --replace run and write its own journal over it, losing the only record of where the
        # app's data went. Nothing is copied into the live service until every journal of it is settled.
        r = left[0]
        raise PitrError(f"{name}: an earlier replace of {r['database']} is {r['result']} "
                        f"({r.get('error') or r.get('why') or 'see status'}); nothing is copied back until it is "
                        f"settled: pctl service pitr {name} status, then resume (or resume --discard-journal after "
                        "checking the databases by hand)")
    svc = svcmod.load(ctx, name)
    if not svc or not on(svc):
        raise PitrError(f"{name}: point-in-time recovery is not on")
    target = parse_time(to)
    if target > dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=5):
        raise PitrError(f"--to {iso(target)} is in the future")
    if database is not None:
        if not DB_RE.match(database) or database not in (svc.get("databases") or {}):
            raise PitrError(f"{name} has no database {database!r} (pctl service show {name})")
        if replace and confirm != database:
            raise PitrError(f"--replace: type the database name to confirm (--confirm {database})")
    elif replace:
        raise PitrError("--replace needs --database")
    root = _mount(p, svc)
    if not (folder := archive_at(root, target)):
        _archive_up_to(svcmod, p, svc, root, target)
    span = reachable(os.path.join(root, folder), target)
    uid = svcmod.CATALOG["postgres"]["uid"]
    sid = stamp()
    tvol, tname = f"paas-svc-{name}-pitr-{sid.lower()}", f"paas-svc-{name}-pitr"
    mem = p.parse_size(svc["memory"])
    committed, budget = p.committed_memory(ctx), p.parse_size(ctx.p["memory_budget"])
    if committed + mem > budget:
        raise PitrError(f"a recovery engine needs {p.fmt_bytes(mem)}; {p.fmt_bytes(max(0, budget - committed))} of the "
                        "memory budget is free")
    import making
    svcmod._undo(p, ctx, "pitr", name)
    p.run(["docker", "rm", "-f", tname], check=False)              # the engine of an earlier --keep; its volume stays
    making.begin(p, ctx, "pitr", name, f"service-{name}", containers=[tname], volumes=[tvol])
    t0 = time.time()
    labels = ["--label", "paas.platform=true", "--label", f"paas.service-name={name}", "--label", "paas.pitr=true"]
    res = {"service": name, "target": iso(target), **({"archive": folder} if folder else {})}
    eng = {"name": f"{name}-pitr", "container": tname, "kind": "postgres"}
    try:
        run = ["docker", "run", "-d", "--name", tname, "--network", "none", "--user", f"{uid}:{uid}", "--read-only",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--memory", str(mem), "--memory-swap", str(mem),
               "--pids-limit", "256", *labels, "--tmpfs", "/tmp"]
        res |= recover(svcmod, p, svc, folder, target, tvol, labels, run, timeout)
        res.pop("span")
        if res.pop("past_the_target"):
            res["note"] = f"nothing was committed between {iso(target)} and the end of the archive ({span['to']})"
        res["seconds_to_recover"] = round(time.time() - t0, 1)
        res["databases"] = {}
        for db in sorted(svc.get("databases") or {}):
            try:                 # a database whose tables could not be counted says so, it is not left out
                counts = svcmod.table_counts(p, eng, db)
                res["databases"][db] = {"tables": len(counts), "rows": sum(int(v or 0) for v in counts.values())}
            except Exception as e:  # noqa: BLE001
                res["databases"][db] = {"error": f"{type(e).__name__}: {str(e)[:200]}"}
        if database and replace:      # the running code meets the recovered schema (section 5: restore is admitted)
            res["code_vs_data"] = restore_admission(svcmod, p, ctx, svc, eng, database)
            held = [x for x in res["code_vs_data"] if not x["go"]]
            if held and not schema_changed_ok:
                raise PitrError(f"{database}: not replaced: " + "; ".join(
                    f"{x['app']}/{x['env']} runs {str(x['release'])[:12]}, which ran on another schema than the one "
                    f"recovered ({'; '.join(x['changes'][:2]) or x['state']})" for x in held[:3]) +
                    ". Its code would meet a schema it never ran on (migrations made after the recovery point are "
                    "not in it). Deploy or roll back to a release that ran on it first, or check that the code "
                    "reads it and add --schema-changed-ok (docs/rollback.md, \"Restores\")")
        if database:
            res["copy"] = _copy_back(svcmod, p, ctx, svc, eng, database, replace, sid)
        if database and replace:      # the release commands (migrations) that finished after TIME are not in this data
            import jobs
            res["release_commands"] = jobs.data_restored(p, ctx, svc, iso(target), who, database=database)
        res["ok"] = True
        ctx.event("service.pitr_restored", service=name, target=res["target"], base=res["base"], database=database,
                  replace=replace, by=who)
        return res
    except Exception as e:
        ctx.event("service.pitr_failed", service=name, stage="restore", target=iso(target), error=str(e)[:300])
        raise
    finally:
        if keep and res.get("ok"):
            making.done(ctx, "pitr", name)
            res["kept"] = {"container": tname, "volume": tvol}
        else:
            with contextlib.suppress(svcmod.ServiceError):         # written down, and tried again at the next reconcile
                svcmod._undo(p, ctx, "pitr", name)


def restore_admission(svcmod, p, ctx, svc: dict, eng: dict, db: str) -> list[dict]:
    """Every environment whose live release is bound to this database: the recovered schema against what that release
    ran on (datastate.compare of its recorded measurement with the recovery engine's). A restore puts older data under
    the running code, the reverse of a rollback; it is admitted by the same rule, as a person's step (0.25, section 5
    of the review's directive: up to 0.24 a --replace took the database name as its only confirmation)."""
    import datastate
    out = []
    for app, env in p.all_active(ctx):
        act = ctx.active(app, env) or {}
        spec = p.stored_spec(ctx, app, env, act.get("release", "-")) if act else None
        for bname, b in ((spec or {}).get("meta", {}).get("bindings") or {}).items():
            if b.get("service") != svc["name"] or (b.get("database") or "") != db:
                continue
            try:
                q = lambda sql, _db=db: svcmod._exec(p, eng, sql, db=_db, timeout=20).strip()  # noqa: E731
                now = {bname: {"service": svc["name"], "database": db, **datastate.measure_db(q, svcmod.FP_SCHEMA)}}
            except Exception as e:  # noqa: BLE001
                now = {bname: {"service": svc["name"], "database": db, "unknown": str(e)[:160]}}
            then = datastate.recorded_for(p, ctx, app, env, act["release"])
            then = then if isinstance(then, dict) and datastate.MISMATCH in then else \
                {bname: then[bname]} if isinstance(then, dict) and bname in then else None
            cmp = datastate.compare(then, now)
            d = datastate.retreat_decision(cmp, automatic=False, kind="unknown")
            out.append({"app": app, "env": env, "release": act["release"], "state": cmp["state"],
                        "changes": cmp["changes"][:10], "go": d["go"]})
    return out


def _copy_back(svcmod, p, ctx, svc: dict, eng: dict, db: str, replace: bool, sid: str) -> dict:
    """The recovered database into the live service: beside the current one, or in its place (the current one kept)."""
    role = (svc["databases"][db] or {}).get("role")
    if not role or not DB_RE.match(role):
        raise PitrError(f"{db}: its role is not recorded")
    # the copy goes to the role that owns the database now, as PostgreSQL says: a service record's role is the
    # console broker's to write, and up to 0.23 a binding of another app that named this database rewrote it
    live = svcmod.database_owner(p, svc, db)
    if live is not None and live != role:
        raise PitrError(f"{db}: the service record names {role} as its role, PostgreSQL says {live} owns it: refusing "
                        "to give the copy to either (look at the record: pctl service show)")
    when = sid[:13].lower()                         # 20261211t2015
    q = svcmod._q
    X = lambda sql, d="postgres": svcmod._exec(p, svc, sql, db=d, timeout=600)  # noqa: E731
    new = f"{db}_at_{when}"[:60] if not replace else db
    old = f"{db}_before_{when}"[:60] if replace else None
    for n in filter(None, (new if not replace else None, old)):
        if X(f"SELECT 1 FROM pg_database WHERE datname = '{n}'").strip():
            raise PitrError(f"a database {n} already exists in {svc['name']}")
    t0 = time.time()
    jpath = journal_path(ctx, svc["name"])
    if replace:            # durable before the first change: a crash from here on is finished or undone (resume())
        _create_journal(p, jpath, {"service": svc["name"], "db": db, "old": old, "role": role, "phase": "started",
                                   "ts": p.iso()})
        X(f"ALTER DATABASE {q(db)} WITH ALLOW_CONNECTIONS false;")
        X(f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{db}' AND pid <> pg_backend_pid();")
        X(f"ALTER DATABASE {q(db)} RENAME TO {q(old)};")
    try:
        # owned by the superuser until the copy is whole: the app's role cannot connect to half a database
        X(f"CREATE DATABASE {q(new)} TEMPLATE template0; REVOKE ALL ON DATABASE {q(new)} FROM PUBLIC;")
        try:
            _, moved, _ = svcmod._pipe(["docker", "exec", eng["container"], "pg_dump", "-U", "postgres", "-Fc", "-d", db],
                                       ["docker", "exec", "-i", svc["container"], "pg_restore", "-U", "postgres", "-d", new,
                                        "--exit-on-error", "--single-transaction"], timeout=6 * 3600)
        except svcmod.ServiceError as e:
            raise PitrError(f"copying {db} back failed: {e}") from e
        if not replace:    # beside the live database: what production schedules must not run a second time here
            X("DO $$ BEGIN IF to_regclass('cron.job') IS NOT NULL THEN UPDATE cron.job SET active = false; END IF; "
              "EXCEPTION WHEN undefined_column THEN NULL; END $$;", new)
        if replace:        # pg_restore ran as one transaction and committed: the copy is whole from here on
            p.write_atomic(jpath, json.dumps({**safefs.load_json(jpath), "phase": "restored", "ts": p.iso()}))
        X(f"ALTER DATABASE {q(new)} OWNER TO {q(role)}; GRANT CONNECT, TEMPORARY ON DATABASE {q(new)} TO {q(role)};")
    except Exception:
        X(f"DROP DATABASE IF EXISTS {q(new)} WITH (FORCE);")
        if replace:
            X(f"ALTER DATABASE {q(old)} RENAME TO {q(db)};")
            X(f"ALTER DATABASE {q(db)} WITH ALLOW_CONNECTIONS true;")
            with contextlib.suppress(FileNotFoundError):
                jpath.unlink()
        raise
    _remember_copy(svcmod, p, ctx, svc["name"], old or new, db, "before" if replace else "recovered")
    with contextlib.suppress(FileNotFoundError):
        jpath.unlink()
    return {"database": db, "into": new, "kept_as": old, "bytes": moved, "seconds": round(time.time() - t0, 1),
            "note": (f"{old} keeps what {db} held before (connections off); drop it when you are sure: "
                     f"pctl service pitr {svc['name']} drop {old} --confirm {old}") if replace else
                    (f"{new} sits beside {db}; the app still uses {db}. Its role may read it; drop it when done: "
                     f"pctl service pitr {svc['name']} drop {new} --confirm {new}")}


def _create_journal(p, jpath, rec: dict) -> None:
    """A new replace journal, never over an existing one: an existing journal is the record of a replace that
    is not settled, and the only one."""
    if jpath.exists() or jpath.is_symlink():
        raise PitrError(f"{jpath} exists: an earlier replace of this service is not settled; nothing was changed")
    jpath.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(jpath, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(rec))
        f.flush()
        os.fsync(f.fileno())
    dfd = os.open(jpath.parent, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _remember_copy(svcmod, p, ctx, name: str, database: str, of: str, kind: str) -> None:
    cur = svcmod.load(ctx, name)
    copies = cur.setdefault("pitr", {}).setdefault("copies", [])
    if database not in {c["database"] for c in copies}:
        copies.append({"database": database, "of": of, "kind": kind, "ts": p.iso()})
    svcmod.save(p, ctx, cur)


# ------------------------------------------------------------------------------------ an interrupted --replace
def journal_path(ctx, name: str):
    return ctx.state / "pitr" / f"{name}.replace.json"


def _catalog(svcmod, p, svc) -> dict[str, dict]:
    """{datname: {"conn": bool, "owner": role}} as the engine says now."""
    out = {}
    for line in svcmod._exec(p, svc, "SELECT datname, datallowconn, pg_get_userbyid(datdba) FROM pg_database;",
                             timeout=600).splitlines():
        parts = line.split("\t")
        if len(parts) == 3:
            out[parts[0]] = {"conn": parts[1] == "t", "owner": parts[2]}
    return out


def journal_problems(svc: dict | None, rec: dict) -> list[str]:
    """A journal is in the state tree, which the broker may write: it is only acted on when it describes a replace
    that this service's record makes possible (its own database and role, a kept name of the form a restore uses)."""
    if not svc:
        return [f"no service {rec.get('service')!r}"]
    db, old, role = rec.get("db"), rec.get("old"), rec.get("role")
    if not all(isinstance(x, str) and DB_RE.match(x) for x in (db, old, role)):
        return ["names in the journal are not database names"]
    if db not in (svc.get("databases") or {}):
        return [f"{db} is not a database of {svc['name']}"]
    if (svc["databases"][db] or {}).get("role") != role:
        return [f"{role} is not the role of {db}"]
    stamp_re = rf"{re.escape(db)}_before_[0-9]{{8}}t[0-9]{{4}}"            # _copy_back: f"{db}_before_{when}"[:60]
    cut = len(old) == 60 and any(re.fullmatch(stamp_re, old + tail) for tail in ("0", "00", "000", "0000", "t0000",
                                                                                 "0t0000", "00t0000"))
    if not (re.fullmatch(stamp_re, old) or cut):
        return [f"{old} is not a name a restore keeps {db} under"]
    return []


def resume(svcmod, p, ctx, name: str | None = None, discard: bool = False) -> list[dict]:
    """Finish or undo a `restore --replace` that was cut off (pctl killed, out of memory, a reboot, power lost).

    The journal says how far it got; the database catalog says what is really there. Until the recovered copy was
    whole (pg_restore committed), the replace is undone: the partial copy is dropped and the original database gets its
    name and its connections back, as it was. Once the copy was whole, it is finished: the copy is given to the app's
    role and the original stays beside it as DB_before_<time>. Runs from the watchdog (every 30 s), at the start of
    every restore, and by hand: `pctl service pitr NAME resume`.

    Since 0.20 the outcome is what the catalog shows afterwards, not what was attempted: the
    postcondition (the app's database exists under its name, accepts connections, belongs to its role, and the kept
    original is there when the replace finished) is read back, and a replace whose postcondition cannot be established
    is "unsettled": the journal stays, Doctor reports it as critical, and nothing claims success. 0.19 reported
    "undone" when neither the database nor its kept original existed. `discard=True` (`resume --discard-journal`)
    retires an unsettled journal once a person has looked; the record of what was seen is kept."""
    out = []
    jdir = ctx.state / "pitr"
    for j in sorted(jdir.glob("*.replace.json")) if jdir.is_dir() else []:
        try:
            rec = safefs.load_json(j)
        except (OSError, ValueError):
            rec = {"service": j.name.removesuffix(".replace.json"), "unreadable": True}
        if name and rec.get("service") != name:
            continue
        try:
            svc = svcmod.load(ctx, rec.get("service", ""))
        except Exception:  # noqa: BLE001 - a refused service record is not acted on either
            svc = None
        bad = ["the journal cannot be read"] if rec.get("unreadable") else journal_problems(svc, rec)
        db, old, role = rec.get("db", ""), rec.get("old", ""), rec.get("role", "")
        done = {"service": rec.get("service"), "database": db}
        if bad:
            done.update(result="unsettled", why="; ".join(bad))
        else:
            q = svcmod._q
            X = lambda sql: svcmod._exec(p, svc, sql, timeout=600)  # noqa: E731
            try:
                have = _catalog(svcmod, p, svc)
                plan = _resume_plan(rec.get("phase"), db in have, old in have)
                if plan == "finish":
                    X(f"ALTER DATABASE {q(db)} OWNER TO {q(role)}; GRANT CONNECT, TEMPORARY ON DATABASE {q(db)} TO {q(role)};"
                      f" ALTER DATABASE {q(db)} WITH ALLOW_CONNECTIONS true;")
                elif plan == "drop-copy-and-rename":
                    X(f"DROP DATABASE IF EXISTS {q(db)} WITH (FORCE);")
                    X(f"ALTER DATABASE {q(old)} RENAME TO {q(db)};")
                    X(f"ALTER DATABASE {q(db)} WITH ALLOW_CONNECTIONS true;")
                elif plan == "rename":
                    X(f"ALTER DATABASE {q(old)} RENAME TO {q(db)};")
                    X(f"ALTER DATABASE {q(db)} WITH ALLOW_CONNECTIONS true;")
                elif plan == "allow":
                    X(f"ALTER DATABASE {q(db)} WITH ALLOW_CONNECTIONS true;")
                after = _catalog(svcmod, p, svc)
                cur = after.get(db) or {}
                ok = bool(cur) and cur.get("conn") is True and cur.get("owner") == role
                if plan == "finish":
                    ok = ok and old in after
                if plan == "none" or not ok:
                    seen = {k: after[k] for k in (db, old) if k in after}
                    done.update(result="unsettled", seen=seen,
                                why=("neither the database nor its kept original exists" if not seen else
                                     f"after '{plan}' the catalog shows {json.dumps(seen, sort_keys=True)}"))
                elif plan == "finish":
                    _remember_copy(svcmod, p, ctx, svc["name"], old, db, "before")
                    done.update(result="finished", kept_as=old)
                else:
                    done.update(result="undone")
            except Exception as e:  # noqa: BLE001 - the engine may be down: the journal stays, Doctor says so, retried
                out.append({**done, "result": "pending", "error": str(e)[:200]})
                continue
        if done["result"] == "unsettled":
            if discard:
                _settle(p, j, rec, {**done, "discarded_by_person": True})
                done["result"] = "discarded"
                ctx.event("service.pitr_journal_discarded", **done)
            else:
                p.write_atomic(j, json.dumps({**rec, "unsettled": done.get("why"), "checked": p.iso()}))
                if not rec.get("unsettled"):
                    ctx.event("service.pitr_unsettled", **done)
            out.append(done)
            continue
        _settle(p, j, rec, done)
        ctx.event("service.pitr_resumed", **done)
        out.append(done)
    return out


def _resume_plan(phase, has_db: bool, has_old: bool) -> str:
    """What to do for a journal's phase and what the catalog holds (the table is in docs/pitr.md)."""
    if phase == "restored":
        if has_db and has_old:
            return "finish"                  # the copy is whole: give it to the role, keep the original beside it
        if has_old:
            return "rename"                  # the copy vanished: the original back under its name
        return "none"                        # no original (dropped by hand?): nothing safe to do automatically
    if has_old:
        return "drop-copy-and-rename" if has_db else "rename"
    return "allow" if has_db else "none"     # cut off before the rename, or nothing left at all


def _settle(p, j: Path, rec: dict, done: dict) -> None:
    """A settled journal is kept beside the live ones as history (never acted on again), not deleted."""
    p.write_atomic(j.with_name(j.name.removesuffix(".replace.json") + f".replace.{int(time.time())}.settled.json"),
                   json.dumps({**rec, "outcome": done, "settled": p.iso()}))
    with contextlib.suppress(FileNotFoundError):
        j.unlink()


def watchdog_resume(svcmod, p, ctx) -> list[str]:
    """The watchdog's part: resume what was cut off, never what is still running (its restore holds the lock)."""
    out = []
    jdir = ctx.state / "pitr"
    for j in sorted(jdir.glob("*.replace.json")) if jdir.is_dir() else []:
        name = j.name.removesuffix(".replace.json")
        try:
            with p.locked(ctx, f"service-{name}", blocking=False):
                for r in resume(svcmod, p, ctx, name):
                    out.append(f"{name}: point-in-time replace of {r['database']} {r['result']}")
        except BlockingIOError:
            continue                                      # a restore is running: it is not cut off
    return out


def pending_findings(ctx) -> list[dict]:
    jdir = ctx.state / "pitr"
    out = []
    for j in sorted(jdir.glob("*.replace.json")) if jdir.is_dir() else []:
        with contextlib.suppress(OSError, ValueError):
            rec = safefs.load_json(j)
            if rec.get("unsettled"):
                out.append({"severity": "critical", "kind": "pitr_replace_unsettled",
                            "title": f"a point-in-time replace of {rec.get('db')} in {rec.get('service')} cannot be settled",
                            "observations": [f"stopped at '{rec.get('phase')}' on {rec.get('ts')}: {rec['unsettled']}",
                                             "nothing was changed automatically; the journal is kept"],
                            "actions": [f"sudo pctl service pitr {rec.get('service')} status",
                                        f"after checking the databases: sudo pctl service pitr {rec.get('service')} "
                                        "resume --discard-journal"]})
                continue
            out.append({"severity": "high", "kind": "pitr_replace_interrupted",
                        "title": f"a point-in-time replace of {rec.get('db')} in {rec.get('service')} was cut off",
                        "observations": [f"stopped at '{rec.get('phase')}' on {rec.get('ts')}; the app may not reach "
                                         f"its database until this is finished or undone"],
                        "actions": [f"sudo pctl service pitr {rec.get('service')} resume"]})
    return out


def drop(svcmod, p, ctx, name: str, copy: str, confirm: str, who: str = "cli") -> dict:
    """Remove a database that a restore left beside the live ones (only those: never a bound database)."""
    svc = svcmod.load(ctx, name)
    if not svc:
        raise PitrError(f"no service {name!r}")
    copies = (svc.get("pitr") or {}).get("copies") or []
    if copy not in {c["database"] for c in copies}:
        raise PitrError(f"{copy} is not a database a restore made in {name}")
    if copy in (svc.get("databases") or {}):
        raise PitrError(f"{copy} is bound by an app")
    if confirm != copy:
        raise PitrError(f"type its name to confirm (--confirm {copy})")
    svcmod._exec(p, svc, f"DROP DATABASE IF EXISTS {svcmod._q(copy)} WITH (FORCE);", timeout=600)
    svc["pitr"]["copies"] = [c for c in copies if c["database"] != copy]
    svcmod.save(p, ctx, svc)
    ctx.event("service.pitr_copy_dropped", service=name, database=copy, by=who)
    return {"service": name, "dropped": copy}
