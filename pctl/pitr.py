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

The throw-away engine and its volume are removed afterwards (`--keep` leaves them for a look)."""
from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import re
import shutil
import time
from pathlib import Path
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees (R11-12)

ARCHIVE_DIR, BASE_DIR, MOUNT = "archive", "base", "/wal"
# an already archived segment with the same bytes is success (a crash between copy and Postgres noting it); a
# different one is a failure Postgres retries and reports, never an overwrite. The copy is synced before it appears
# under its real name, so a segment in the archive is always complete.
ARCHIVE_COMMAND = ("if [ -f /wal/archive/%f ]; then cmp -s %p /wal/archive/%f; else cp %p /wal/archive/.%f.tmp && "
                   "sync /wal/archive/.%f.tmp && mv /wal/archive/.%f.tmp /wal/archive/%f; fi")
SETTINGS = {"archive_mode": "on", "archive_command": ARCHIVE_COMMAND, "archive_timeout": "60"}
HBA_LINE = "local   replication postgres                 trust"
WAL_RE = re.compile(r"^[0-9A-F]{24}(\.partial)?$")
BACKUP_FILE_RE = re.compile(r"^[0-9A-F]{24}\.[0-9A-F]{8}\.backup$")
BASE_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z$")
DB_RE = re.compile(r"^[a-z][a-z0-9_]{0,40}$")
DEFAULT_KEEP_DAYS, MAX_KEEP_DAYS = 7, 35


class PitrError(Exception):
    pass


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


def cleanup_names(names: list[str], keep_from: str) -> list[str]:
    """Archive files older than `keep_from` (a WAL file name), compared on log and segment like pg_archivecleanup:
    the timeline is not part of the order. Timeline history files are always kept."""
    if not WAL_RE.match(keep_from or ""):
        return []
    cut = keep_from[8:24]
    return [n for n in names if (WAL_RE.match(n) or BACKUP_FILE_RE.match(n)) and n[8:24] < cut]


def prune(root: str, keep_days: int, now: float | None = None) -> dict:
    """Base backups older than keep_days (the newest always stays), then the archive older than the oldest kept base."""
    now = time.time() if now is None else now
    bs = bases(root)
    gone = []
    for b in bs[:-1]:
        if now - float(b.get("done_epoch") or 0) > keep_days * 86400:
            shutil.rmtree(os.path.join(root, BASE_DIR, b["id"]), ignore_errors=True)
            gone.append(b["id"])
    kept = [b for b in bs if b["id"] not in gone]
    removed = []
    if kept:
        arch = os.path.join(root, ARCHIVE_DIR)
        with contextlib.suppress(FileNotFoundError):
            for n in cleanup_names(sorted(os.listdir(arch)), kept[0].get("start_wal", "")):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(os.path.join(arch, n))
                    removed.append(n)
    return {"bases_removed": gone, "segments_removed": len(removed)}


def window(root: str) -> dict:
    """The span a restore can reach: from the end of the oldest finished base backup to the newest archived segment
    (plus whatever the live engine has not archived yet, which only the live engine has)."""
    bs, segs = bases(root), segments(root)
    return {"from": bs[0]["done"] if bs else None,
            "to": dt.datetime.fromtimestamp(segs[-1][1], dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if segs and bs else None,
            "bases": len(bs), "segments": len(segs), "bytes": sum(s[2] for s in segs) +
            sum(int(b.get("bytes") or 0) for b in bs)}


# ------------------------------------------------------------------------------------------ turn on / off
def enable(svcmod, p, ctx, name: str, keep_days: int = DEFAULT_KEEP_DAYS, who: str = "cli") -> dict:
    svc = svcmod.load(ctx, name)
    if not svc:
        raise PitrError(f"no service {name!r}")
    if svc["kind"] != "postgres":
        raise PitrError("point-in-time recovery is for postgres services (a Supabase plane is restored from its backups)")
    if not isinstance(keep_days, int) or not 1 <= keep_days <= MAX_KEEP_DAYS:
        raise PitrError(f"--keep-days: 1 to {MAX_KEEP_DAYS}")
    if svc.get("stopped"):
        raise PitrError(f"{name} is stopped: start it first")
    vol = init_volume(svcmod, p, name, svc["image"])
    _hba(svcmod, p, svc)
    was = (svc.get("pitr") or {}).get("on")
    svc["pitr"] = {"on": True, "keep_days": keep_days, "since": (svc.get("pitr") or {}).get("since") or p.iso(), "by": who}
    svcmod.save(p, ctx, svc)
    restarted = False
    if not was or "archive_mode=on" not in " ".join(_container_cmd(p, svc)):
        _recreate(svcmod, p, ctx, svc)              # archive_mode needs a restart: a clean shutdown, seconds
        restarted = True
    first = base_backup(svcmod, p, ctx, name)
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
    p.run(["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE",
           "--cap-add", "FOWNER", "-v", f"{vol}:/w", "--entrypoint", "sh", image, "-c",
           f"mkdir -p /w/{ARCHIVE_DIR} /w/{BASE_DIR} && chown {uid}:{uid} /w /w/{ARCHIVE_DIR} /w/{BASE_DIR} && chmod 700 /w"])
    return vol


def disable(svcmod, p, ctx, name: str, who: str = "cli") -> dict:
    svc = svcmod.load(ctx, name)
    if not svc or not on(svc):
        raise PitrError(f"{name}: point-in-time recovery is not on")
    svc["pitr"] = {**svc["pitr"], "on": False, "off_since": p.iso(), "off_by": who}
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

    A base made with "-X stream" (R9-7) keeps the WAL written during it in pg_wal.tar.gz, beside base.tar.gz rather
    than inside it: unpacked into pg_wal, it makes the base consistent without the archive, as "-X fetch" did."""
    return (f"tar -xzf {bdir}/base.tar.gz -C {data} && "
            f"if [ -f {bdir}/pg_wal.tar.gz ]; then tar -xzf {bdir}/pg_wal.tar.gz -C {data}/pg_wal; fi")


def base_backup(svcmod, p, ctx, name: str) -> dict:
    svc = svcmod.load(ctx, name)
    if not svc or not on(svc):
        raise PitrError(f"{name}: point-in-time recovery is not on (pctl service pitr {name} on)")
    t0 = time.time()
    sid = stamp()
    start_wal = svcmod._exec(p, svc, "SELECT pg_walfile_name(pg_current_wal_lsn());").strip()
    dest = f"{MOUNT}/{BASE_DIR}/{sid}"
    # R9-7: "-X fetch" (up to 0.21.0) fetched the WAL written during the backup at its end, which PostgreSQL may have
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
    try:                         # a size that could not be read is unknown (None), never 0 bytes (§14)
        root = _mount(p, svc)
        for f in os.scandir(os.path.join(root, BASE_DIR, sid)):
            size += f.stat(follow_symlinks=False).st_size
    except Exception:  # noqa: BLE001 - shown only; the backup itself succeeded
        size = None
    rec = {"start_wal": start_wal, "done": iso(done), "done_epoch": done.timestamp(), "bytes": size,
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
    bs = bases(root)
    made = None
    if not bs or time.time() - float(bs[-1].get("done_epoch") or 0) > max_age_h * 3600:
        made = base_backup(svcmod, p, ctx, name)
    pr = prune(root, int(svc["pitr"].get("keep_days") or DEFAULT_KEEP_DAYS))
    return {"base": made, **pr}


# ------------------------------------------------------------------------------------------ status
ARCHIVER_SQL = ("SELECT json_build_object('archived', archived_count, 'last_archived', last_archived_wal, "
                "'last_archived_time', last_archived_time, 'failed', failed_count, 'last_failed', last_failed_wal, "
                "'last_failed_time', last_failed_time) FROM pg_stat_archiver;")


def status(svcmod, p, ctx, name: str) -> dict:
    svc = svcmod.load(ctx, name)
    if not svc:
        raise PitrError(f"no service {name!r}")
    out = {"service": name, "on": on(svc), **{k: (svc.get("pitr") or {}).get(k) for k in ("keep_days", "since")}}
    if not on(svc):
        return out
    with contextlib.suppress(Exception):
        root = _mount(p, svc)
        out["window"] = window(root)
        out["bases"] = [{k: b.get(k) for k in ("id", "done", "bytes", "seconds")} for b in bases(root)]
    with contextlib.suppress(Exception):
        out["archiver"] = json.loads(svcmod._exec(p, svc, ARCHIVER_SQL).strip())
    out["findings"] = findings(out)
    return out


def findings(st: dict) -> list[dict]:
    out = []
    if not st.get("on"):
        return out
    a = st.get("archiver") or {}
    if a.get("last_failed_time") and (not a.get("last_archived_time") or a["last_failed_time"] > a["last_archived_time"]):
        out.append({"severity": "high", "title": "WAL archiving is failing",
                    "observations": [f"last failure {a['last_failed_time']} on {a.get('last_failed')}"],
                    "why": "Point-in-time recovery stops at the last archived segment, and the engine keeps every "
                           "unarchived segment on its own disk until archiving works again.",
                    "action": f"pctl service pitr {st['service']} (status); check the free space of the volume"})
    w = st.get("window") or {}
    bs = st.get("bases") or []
    if not bs:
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
def _pick_base(bs: list[dict], target: dt.datetime) -> dict:
    ok = [b for b in bs if b.get("done") and dt.datetime.fromisoformat(b["done"].replace("Z", "+00:00")) <= target]
    if not ok:
        first = bs[0]["done"] if bs else None
        raise PitrError(f"no base backup finished before {iso(target)}" + (f"; the earliest point is {first}" if first else
                                                                          "; take one: pctl service pitr NAME base"))
    return ok[-1]


def restore(svcmod, p, ctx, name: str, to: str, database: str | None = None, replace: bool = False,
            confirm: str = "", keep: bool = False, who: str = "cli", timeout: int = 3 * 3600,
            schema_changed_ok: bool = False) -> dict:
    left = [r for r in resume(svcmod, p, ctx, name) if r["result"] in ("pending", "unsettled")]
    if left and database is not None:
        # R8-6: 0.20 stopped only for a "pending" journal; an "unsettled" one (the catalog contradicts it, a person has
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
    base = _pick_base(bases(root), target)
    cat = svcmod.CATALOG["postgres"]
    uid, data = cat["uid"], cat["data"]
    sid = stamp()
    tvol, tname = f"paas-svc-{name}-pitr-{sid.lower()}", f"paas-svc-{name}-pitr"
    mem = p.parse_size(svc["memory"])       # recovery needs at least the live engine's connection and worker settings
    committed, budget = p.committed_memory(ctx), p.parse_size(ctx.p["memory_budget"])
    if committed + mem > budget:
        raise PitrError(f"a recovery engine needs {p.fmt_bytes(mem)}; {p.fmt_bytes(max(0, budget - committed))} of the "
                        "memory budget is free")
    p.run(["docker", "rm", "-f", tname], check=False)
    t0 = time.time()
    labels = ["--label", "paas.platform=true", "--label", f"paas.service-name={name}", "--label", "paas.pitr=true"]
    p.run(["docker", "volume", "create", *labels, tvol])
    res = {"service": name, "target": iso(target), "base": base["id"], "base_done": base["done"]}
    bdir = f"{MOUNT}/{BASE_DIR}/{base['id']}"
    try:
        p.run(["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "-v", f"{tvol}:/d",
               "--entrypoint", "chown", svc["image"], f"{uid}:{uid}", "/d"])
        p.run(["docker", "run", "--rm", "--network", "none", "--user", f"{uid}:{uid}", "--cap-drop", "ALL",
               "-v", f"{tvol}:{data}", "-v", f"{volume(name)}:{MOUNT}:ro", "--entrypoint", "sh", svc["image"], "-c",
               f"chmod 700 {data} && {unpack_base_sh(bdir, data)} && "
               f"touch {data}/recovery.signal && rm -f {data}/postmaster.pid"], timeout=6 * 3600)
        settings = {**svcmod.pg_settings(svcmod.mb(p, svc["memory"]), svc.get("planner")),
                    "archive_mode": "off", "listen_addresses": "", "restore_command": f"cp {MOUNT}/{ARCHIVE_DIR}/%f %p",
                    "recovery_target_time": target.strftime("%Y-%m-%d %H:%M:%S+00"), "recovery_target_action": "promote",
                    "recovery_target_inclusive": "true"}
        args = [x for k, v in settings.items() for x in ("-c", f"{k}={v}")]
        p.run(["docker", "run", "-d", "--name", tname, "--network", "none", "--user", f"{uid}:{uid}", "--read-only",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--memory", str(mem), "--memory-swap", str(mem),
               "--pids-limit", "256", *labels, "--tmpfs", f"/var/run/postgresql:uid={uid},gid={uid},mode=0700",
               "--tmpfs", "/tmp", "--shm-size", "64m", "-v", f"{tvol}:{data}", "-v", f"{volume(name)}:{MOUNT}:ro",
               svc["image"], "postgres", *args])
        eng = {"name": f"{name}-pitr", "container": tname, "kind": "postgres"}
        deadline = time.time() + timeout
        while True:
            running = p.run(["docker", "inspect", "-f", "{{.State.Running}}", tname], check=False).stdout.strip()
            if running != "true":
                log = p.run(["docker", "logs", "--tail", "40", tname], check=False)
                text = (log.stdout or "") + (log.stderr or "")
                if "recovery ended before configured recovery target was reached" in text:
                    w = window(root)
                    raise PitrError(f"the archive does not reach {iso(target)}: it ends about {w.get('to')} (the live "
                                    "engine archives a segment at least once a minute while anything is written)")
                key = [ln for ln in text.splitlines() if re.search(r"\b(FATAL|PANIC|ERROR):", ln)] or text.strip().splitlines()[-4:]
                raise PitrError("the recovery engine stopped: " + " | ".join(key[-4:])[-600:])
            with contextlib.suppress(Exception):
                if svcmod._exec(p, eng, "SELECT pg_is_in_recovery();", timeout=20).strip() == "f":
                    break
            if time.time() > deadline:
                raise PitrError(f"recovery did not finish within {timeout} s")
            time.sleep(1)
        res["replayed_until"] = (svcmod._exec(p, eng, "SELECT coalesce(to_char(pg_last_xact_replay_timestamp() AT TIME "
                                                      "ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), '')").strip() or None)
        res["seconds_to_recover"] = round(time.time() - t0, 1)
        res["databases"] = {}
        for db in sorted(svc.get("databases") or {}):
            try:                 # a database whose tables could not be counted says so (§14), it is not left out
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
        res["ok"] = True
        ctx.event("service.pitr_restored", service=name, target=res["target"], base=base["id"], database=database,
                  replace=replace, by=who)
        return res
    except Exception as e:
        ctx.event("service.pitr_failed", service=name, stage="restore", target=iso(target), error=str(e)[:300])
        raise
    finally:
        if not keep:
            p.run(["docker", "rm", "-f", tname], check=False)
            p.run(["docker", "volume", "rm", "-f", tvol], check=False)
        else:
            res["kept"] = {"container": tname, "volume": tvol}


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
    # console broker's to write, and up to 0.23 a binding of another app that named this database rewrote it (R11-19)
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
    """A new replace journal, never over an existing one (R8-6): an existing journal is the record of a replace that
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

    Since 0.20 (Review #7, R7-4) the outcome is what the catalog shows afterwards, not what was attempted: the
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
        except Exception:  # noqa: BLE001 - a refused service record (R7-3) is not acted on either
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
