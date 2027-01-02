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
import struct
import subprocess
import time
import zlib
from pathlib import Path
import clock
import moments
import pgload
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees
from moments import (ARCHIVE_DIR, ASIDE, BASE_DIR, DB_RE, DEFAULT_KEEP_DAYS, MOUNT, PitrError, READ_EVERY, READ_FRESH, READING, archive_at,  # noqa: F401 - what every archive has
                     base_by_itself, bases, formers, iso, parse_time, record, stamp, starts, volume)

# Segments are stored compressed: one that archive_timeout closes after a minute is 16 MiB of mostly zeros,
# and up to 0.25 an almost idle database wrote 22 GiB of them a day onto the disk it lives on (measured: 16 MiB become
# 17 KiB). A segment that is already archived (compressed, or plain by an earlier version) with the same content is
# success (a crash between the copy and Postgres noting it); a different one is a failure Postgres retries and reports,
# never an overwrite. The copy is synced before it appears under its real name, so a segment in the archive is complete.
# It has the time of the segment itself, its last write. Up to 0.27 it had the time it was copied at, and when the archive was behind
# (a heavy load, a full disk an hour long) it was said to reach a moment that it did not have yet (_archive_up_to).
ARCHIVE_COMMAND = ("if [ -f /wal/archive/%f.gz ]; then gzip -dc /wal/archive/%f.gz | cmp -s - %p; "
                   "elif [ -f /wal/archive/%f ]; then cmp -s %p /wal/archive/%f; "
                   "else gzip -1 -c %p > /wal/archive/.%f.tmp && { touch -r %p /wal/archive/.%f.tmp || :; } && sync /wal/archive/.%f.tmp && "
                   "mv /wal/archive/.%f.tmp /wal/archive/%f.gz; fi")
SETTINGS = {"archive_mode": "on", "archive_command": ARCHIVE_COMMAND, "archive_timeout": "60"}
HBA_LINE = "local   replication postgres                 trust"
WAL_RE = re.compile(r"^[0-9A-F]{24}(\.partial)?(\.gz)?$")
BACKUP_FILE_RE = re.compile(r"^[0-9A-F]{24}\.[0-9A-F]{8}\.backup(\.gz)?$")


def restore_command(archive: str) -> str:
    """How a recovering engine reads the archive: a compressed segment, or a plain one of an earlier version."""
    return f"if [ -f {archive}/%f.gz ]; then gzip -dc {archive}/%f.gz > %p; else cp {archive}/%f %p; fi"


def on(svc: dict) -> bool:
    return bool((svc.get("pitr") or {}).get("on")) and svc.get("kind") == "postgres"


def run_extra(svc: dict) -> tuple[list[str], dict]:
    """What the engine's container gets when PITR is on: the archive volume and the archiving settings."""
    if not on(svc):
        return [], {}
    return ["-v", f"{volume(svc['name'])}:{MOUNT}"], dict(SETTINGS)


# ------------------------------------------------------------------------------------------ the archive on disk
_mount, _at, _recreate = moments.mount, moments.at, moments.recreate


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
    """Another cluster archives into this volume from now on (moments.set_aside)."""
    return moments.set_aside(p, svc["name"], svc["image"], svcmod.CATALOG["postgres"]["uid"])


def cleanup_names(names: list[str], keep_from: str) -> list[str]:
    """Archive files older than `keep_from` (a WAL file name), compared on log and segment like pg_archivecleanup:
    the timeline is not part of the order. Timeline history files are always kept."""
    if not WAL_RE.match(keep_from or ""):
        return []
    cut = keep_from[8:24]
    return [n for n in names if (WAL_RE.match(n) or BACKUP_FILE_RE.match(n)) and n[8:24] < cut]


def _start(base: dict) -> int:
    return seg_number(base["start_wal"]) if WAL_RE.match(str(base.get("start_wal"))) else -1


def prune(root: str, keep_days: int, now: float | None = None) -> dict:
    """What is older than keep_days (moments.old_ones), and the archive older than the oldest base that is kept."""
    gone, first = moments.old_ones(root, keep_days, time.time() if now is None else now, _start)
    removed, arch = [], os.path.join(root, ARCHIVE_DIR)
    with contextlib.suppress(FileNotFoundError):
        for n in cleanup_names(sorted(os.listdir(arch)), (first or {}).get("start_wal", "")):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(arch, n))
                removed.append(n)
    return {"bases_removed": gone, "segments_removed": len(removed)}


def seg_number(name: str) -> int:
    """A segment's place in the WAL (16 MiB segments), without its timeline."""
    return int(name[8:16], 16) * 256 + int(name[16:24], 16)


def spans(root: str) -> list[dict]:
    """The spans of time a restore can reach (moments.spans): a segment on two timelines counts from the later one."""
    at: dict[int, float] = {}
    for name, mtime, _ in segments(root):
        at[seg_number(name)] = max(mtime, at.get(seg_number(name), 0))
    return moments.spans(at, bases(root), _start)


def window(root: str) -> dict:
    """What a restore can reach (moments.window), plus whatever the live engine has not archived yet, which only it has."""
    return {**moments.window(root, segments, spans), "plain": sum(1 for s in segments(root) if not s[0].endswith(".gz"))}


# ------------------------------------------------------------------------------------------ turn on / off
def enable(svcmod, p, ctx, name: str, keep_days: int | None = None, who: str = "cli") -> dict:
    """Turn it on, change `keep_days`, or have the engine archive the way this version does. Repeating it is free: the engine
    is restarted only when its settings differ, and a base younger than a day is kept."""
    svc = svcmod.load(ctx, name)
    if not svc:
        raise PitrError(f"no service {name!r}")
    keep_days = moments.keep(svc, keep_days)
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
    return moments.init_volume(p, name, "postgres", image, svcmod.CATALOG["postgres"]["uid"])


def disable(svcmod, p, ctx, name: str, who: str = "cli") -> dict:
    svc = svcmod.load(ctx, name)
    if not svc or not on(svc) and not _compresses(p, svc):       # said and not done: a run that was cut off, also by an earlier version
        raise PitrError(f"{name}: point-in-time recovery is not on")
    svc["pitr"] = {**(svc.get("pitr") or {}), "on": False, "off_since": p.iso(), "off_by": who}
    svcmod.save(p, ctx, svc)
    _recreate(svcmod, p, ctx, svc)
    ctx.event("service.pitr_off", service=name, by=who)
    return {"service": name, "on": False, "volume_kept": volume(name),
            "note": f"the archive stays in {volume(name)} until you remove the volume; nightly backups still cover the service"}


def _archives_as_now(p, svc: dict) -> bool:
    """Whether the running engine archives with this version's command (an engine keeps the settings it started with)."""
    return f"archive_command={ARCHIVE_COMMAND}" in moments.started_with(p, svc)


def _compresses(p, svc: dict) -> bool:
    """Whether it archives compressed: with the command of 0.26 and 0.27 too, which is another one."""
    return any(a.startswith("archive_command=") and "gzip -1 -c %p" in a for a in moments.started_with(p, svc))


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


BASE_LIMIT = 6 * 3600                # seconds for one base backup
SLOT = "paas_base_"                  # and when that base backup began


@contextlib.contextmanager
def _held(svcmod, p, svc: dict, sid: str):
    """The replication slot that holds the WAL a base backup needs, from before it begins. pg_basebackup makes one of its own only after PostgreSQL
    has named the segment the backup starts in: a checkpoint between the two took that segment away, and the backup failed (15 of 47 beside
    checkpoints without a pause, none of 31 with this). What a killed command leaves holds no more than max_slot_wal_keep_size, and goes with the next one."""
    slot, old = f"{SLOT}{sid.lower()}", f"{SLOT}{stamp(dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=BASE_LIMIT + 3600)).lower()}"
    svcmod._exec(p, svc, f"SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE NOT active AND left(slot_name, {len(SLOT)}) = '{SLOT}' "
                 f"AND slot_name < '{old}';")
    svcmod._exec(p, svc, f"SELECT pg_create_physical_replication_slot('{slot}', true);")
    try:
        yield slot
    finally:
        try:                         # its reader has just gone, and PostgreSQL may not have noticed yet
            svcmod._exec(p, svc, "DO $$ BEGIN FOR i IN 1..100 LOOP EXIT WHEN NOT EXISTS (SELECT FROM pg_replication_slots WHERE "
                         f"slot_name = '{slot}' AND active); PERFORM pg_sleep(0.1); END LOOP; PERFORM pg_drop_replication_slot('{slot}'); END $$;")
        except (p.PctlError, OSError, subprocess.SubprocessError) as e:
            p.log("warn", "the slot of a base backup stays until the next one", service=svc["name"], slot=slot, error=str(e)[-200:])


def base_backup(svcmod, p, ctx, name: str) -> dict:
    svc = svcmod.load(ctx, name)
    if not svc or not on(svc):
        raise PitrError(f"{name}: point-in-time recovery is not on (pctl service pitr {name} on)")
    t0, root = time.time(), _mount(p, svc)
    sid = moments.new_id(root)
    start_wal, _, system = svcmod._exec(p, svc, "SELECT pg_walfile_name(pg_current_wal_lsn()), (SELECT system_identifier FROM pg_control_system());"
                                        ).strip().partition("\t")
    dest = f"{MOUNT}/{BASE_DIR}/{sid}"
    # "-X fetch" (up to 0.21.0) fetched the WAL written during the backup at its end, which PostgreSQL may have
    # removed by then (no wal_keep_size, no slot): measured, a base backup of 192 MiB failed while the database kept
    # writing. "-X stream" streams it alongside through a replication slot, which holds it (up to max_slot_wal_keep_size,
    # 1 GiB, written during the backup). The restore still replays from the archive.
    with _held(svcmod, p, svc, sid) as slot:
        r = p.run(["docker", "exec", svc["container"], "pg_basebackup", "-h", "/var/run/postgresql", "-U", "postgres",
                   "-D", dest, "-Ft", "-z", "-X", "stream", "--slot", slot, "--checkpoint=fast", "--no-password",
                   "-l", f"paas {sid}"], check=False, timeout=BASE_LIMIT)
    if r.returncode != 0:
        p.run(["docker", "exec", svc["container"], "rm", "-rf", dest], check=False)
        ctx.event("service.pitr_failed", service=name, stage="base", error=(r.stderr or "")[-300:])
        raise PitrError(f"{name}: base backup failed: {(r.stderr or '').strip()[-300:]}")
    svcmod._exec(p, svc, "SELECT pg_switch_wal();")   # the base's end reaches the archive now, not in a minute
    done = dt.datetime.now(dt.timezone.utc)
    size: int | None = 0
    try:                         # a size that could not be read is unknown (None), never 0 bytes
        for f in os.scandir(os.path.join(root, BASE_DIR, sid)):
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


def maintain(svcmod, p, ctx, name: str, max_age_h: float = 20) -> dict:
    """Nightly, before the host backup: a new base backup when the newest is older than max_age_h, then pruning."""
    svc = svcmod.load(ctx, name)
    if not svc or not on(svc) or svc.get("stopped"):
        return {"skipped": True}
    root = _mount(p, svc)
    made = None
    if moments.due(root, spans, max_age_h):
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
        out.update(moments.recorded(svcmod, p, ctx, name) if p.in_broker() else moments.reading(p, svc, window))
    except Exception as e:  # noqa: BLE001
        out["unread"] = f"the archive: {str(e).strip()[:200] or type(e).__name__}"
    try:
        out["archiver"] = json.loads(svcmod._exec(p, svc, ARCHIVER_SQL).strip())
        out["compressing"] = _compresses(p, svc)
    except Exception as e:  # noqa: BLE001
        out["unasked"] = f"the engine: {str(e).strip()[:200] or type(e).__name__}"
    out["findings"] = findings(out)
    return out


def findings(st: dict) -> list[dict]:
    out = []
    if not st.get("on"):
        return out
    out += moments.unknown_finding(st)
    a = st.get("archiver") or {}
    if a.get("last_failed_time") and (not a.get("last_archived_time") or a["last_failed_time"] > a["last_archived_time"]):
        out.append({"severity": "high", "title": "WAL archiving is failing",
                    "observations": [f"last failure {a['last_failed_time']} on {a.get('last_failed')}"],
                    "why": "Point-in-time recovery stops at the last archived segment, and the engine keeps every "
                           "unarchived segment on its own disk until archiving works again.",
                    "action": f"pctl service pitr {st['service']} (status); check the free space of the volume"})
    out += moments.hole_finding(st, "A segment of the archive") + moments.room_finding(st)
    keep = int(st.get("keep_days") or DEFAULT_KEEP_DAYS)
    if st.get("compressing") is False:
        out.append({"severity": "medium", "title": "The engine still archives without compression",
                    "observations": ["it runs with the settings of an earlier version until it is restarted"],
                    "why": "An almost idle database then writes about 22 GiB of archive a day; compressed, less than 100 MiB.",
                    "action": f"pctl service pitr {st['service']} on --keep-days {keep} (restarts the engine: seconds)"})
    return out + moments.base_finding(st, "WAL")


# ------------------------------------------------------------------------------------------ restore
def reachable(root: str, target: dt.datetime) -> dict:
    return moments.reachable(spans(root), target)


def _archive_up_to(svcmod, p, svc: dict, root: str, target: dt.datetime, wait: int = 30) -> bool | None:
    """What the engine has written is archived now, not in a minute, when the archive does not reach `target` by itself. True: the archive has all that
    was written up to then. False: not yet, the engine runs and has more. None: the engine does not run, and nobody can say.
    The times of an engine that was started by 0.27 or before say when a segment was copied, and not what is in it: so its last segment is waited for."""
    if not (sp := spans(root)):
        return None
    if target.timestamp() <= sp[-1]["to_epoch"] and _archives_as_now(p, svc):
        return True
    if not p.container_running(svc["container"]):
        return None
    with contextlib.suppress(p.PctlError, OSError, subprocess.SubprocessError, ValueError, IndexError):       # a stopped engine has nothing more to give
        mark = seg_number(svcmod._exec(p, svc, "SELECT pg_logical_emit_message(true, 'paas', 'pitr'); SELECT pg_walfile_name(pg_switch_wal());").split()[-1])
        end = time.time() + wait
        while not (there := mark <= max((seg_number(n) for n, _, _ in segments(root)), default=-1)) and time.time() < end:
            time.sleep(0.2)
        return there
    return None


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
    import making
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
    making.named(p, [*run, *args(settings | until)])
    past = False
    if not _recovered(svcmod, p, eng, deadline):
        # PostgreSQL stops at the first commit after the time asked for, and there is none: nothing was written between
        # that time and the end of the archive, which reaches past it (reachable). The end is that state.
        past = True
        p.run(["docker", "rm", "-f", tname], check=False)
        making.named(p, [*run, *args(settings)])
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
    whole = True if (folder := archive_at(root, target)) else _archive_up_to(svcmod, p, svc, root, target)
    span = reachable(os.path.join(root, folder), target)
    uid = svcmod.CATALOG["postgres"]["uid"]
    sid = stamp()
    tvol, tname = f"paas-svc-{name}-pitr-{sid.lower()}", f"paas-svc-{name}-pitr"
    mem = p.parse_size(svc["memory"])
    moments.room(p, ctx, mem)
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
            until = f"the archive holds nothing after {res['replayed_until'] or res['base_done']}"
            if whole is False:
                raise PitrError(f"{until} yet: {name} wrote more, and its archive is behind (pctl service pitr {name} status). Try again in a few minutes, or ask for a moment before that")
            res["note"] = f"nothing was committed between {iso(target)} and the end of the archive ({span['to']})" if whole else (
                f"{until}, and {name} does not run: whether it had written more before {iso(target)} is not known")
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
                now = {bname: {"service": svc["name"], "database": db, **datastate.measure_pg(p, eng, db)}}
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
    import seeding
    made = db if replace else seeding.filling(f"{db} at a moment")             # half a copy is no database of anybody's: not in a backup, and gone with the next one
    t0 = time.time()
    jpath = journal_path(ctx, svc["name"])
    if replace:            # durable before the first change: a crash from here on is finished or undone (resume())
        _create_journal(p, jpath, {"service": svc["name"], "db": db, "old": old, "role": role, "phase": "started",
                                   "ts": p.iso()})
        X(f"ALTER DATABASE {q(db)} WITH ALLOW_CONNECTIONS false;")
        X(f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{db}' AND pid <> pg_backend_pid();")
        X(f"ALTER DATABASE {q(db)} RENAME TO {q(old)};")
    try:
        # the app's role cannot connect to half a database, its own as it is
        X(f"DROP DATABASE IF EXISTS {q(made)} WITH (FORCE)")
        X(f"CREATE DATABASE {q(made)} TEMPLATE template0; ALTER DATABASE {q(made)} OWNER TO {q(role)}; REVOKE ALL ON DATABASE {q(made)} FROM PUBLIC; "
          f"REVOKE CONNECT ON DATABASE {q(made)} FROM {q(role)};")
        try:               # beside the live database: what production schedules must not run a second time here
            _, moved = pgload.archive(svcmod, p, svc, made, ["docker", "exec", eng["container"], "pg_dump", "-U", "postgres", "-Fc", "-d", db], create=False,
                                      timeout=6 * 3600, then="" if replace else svcmod.JOBS_OFF)
        except (svcmod.ServiceError, p.PctlError) as e:
            raise PitrError(f"copying {db} back failed: {e}") from e
        X(pgload.settings(svcmod, p, eng, db, made, svc) or "SELECT 1")
        if replace:        # every row, key and right of it is there: the copy is whole from here on
            p.write_atomic(jpath, json.dumps({**safefs.load_json(jpath), "phase": "restored", "ts": p.iso()}))
        X(f"GRANT ALL ON DATABASE {q(made)} TO {q(role)};")
        if not replace:
            X(f"ALTER DATABASE {q(made)} RENAME TO {q(new)}")
    except Exception:
        X(f"DROP DATABASE IF EXISTS {q(made)} WITH (FORCE);")
        if replace:
            X(f"ALTER DATABASE {q(old)} RENAME TO {q(db)};")
            X(f"ALTER DATABASE {q(db)} WITH ALLOW_CONNECTIONS true;")
            with contextlib.suppress(FileNotFoundError):
                jpath.unlink()
        raise
    moments.remember_copy(svcmod, p, ctx, svc["name"], old or new, db, "before" if replace else "recovered")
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
                    X(f"ALTER DATABASE {q(db)} OWNER TO {q(role)}; GRANT ALL ON DATABASE {q(db)} TO {q(role)};"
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
                    moments.remember_copy(svcmod, p, ctx, svc["name"], old, db, "before")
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
    copies = moments.droppable(svc, copy, confirm)
    svcmod._exec(p, svc, f"DROP DATABASE IF EXISTS {svcmod._q(copy)} WITH (FORCE);", timeout=600)
    svc["pitr"]["copies"] = [c for c in copies if c["database"] != copy]
    svcmod.save(p, ctx, svc)
    ctx.event("service.pitr_copy_dropped", service=name, database=copy, by=who)
    return {"service": name, "dropped": copy}
