"""Point-in-time recovery for managed MariaDB services (docs/pitr.md, "MariaDB"): the counterpart of pitr.py, with the same commands.

    pctl service pitr NAME on|off|base|status, restore --to TIME [--database DB]; pctl service restore NAME --to latest|TIME

The engine writes its binary log straight into the archive volume (moments.py), synced with every commit: there is nothing to copy, and what was
committed a moment ago is in it. A base backup is mariadb-backup's, taken every night in a container of its own beside the engine: in the engine's own
it was killed for memory at 160 MB, and took the engine with it (measured).

A restore unpacks a base, lets the engine finish it, and gives it the log from there on as a replica takes it: its own thread reads the files as they
are. The usual way, mariadb-binlog's statements into a client, needs the largest transaction three times over in memory, and an engine of 128 MB was
killed by one of 20 MB (measured). Neither says a word when a whole file is missing in the middle. So the files are read here first (read): each says
which transactions there were before it, and that has to be what the one before it ends with; a transaction is taken whole or not at all, and only when
everything in it began before the moment asked for. The log notes when a statement began, not when it was committed. In the end the engine has to say
that it stands where the plan ends.

What it does not do: put one database in the place of the live one (`--replace`). MariaDB cannot rename a database. The copy is put beside it, or the
whole service goes back (pctl service restore)."""
from __future__ import annotations

import collections
import contextlib
import datetime as dt
import json
import os
import re
import secrets
import struct
import time

import clock
import logwords
import making
import mariadb
import moments
import safefs
import unittime
from moments import ARCHIVE_DIR, ASIDE, BASE_DIR, MOUNT, PitrError, archive_at, iso, parse_time, stamp, volume  # noqa: F401 - what every archive has

KIND, UID = "mariadb", 10080
FILE_RE = re.compile(r"^bin\.([0-9]{6,10})$")
SETTINGS = {"log_bin": f"{MOUNT}/{ARCHIVE_DIR}/bin", "log_bin_compress": "ON", "binlog_format": "ROW", "sync_binlog": "1", "server_id": "1", "max_binlog_size": "64M",
            "binlog_gtid_index": "OFF", "log_bin_trust_function_creators": "ON"}       # else no app may make a trigger or a function
_mount, _recreate = moments.mount, moments.recreate


def on(svc: dict) -> bool:
    return bool((svc.get("pitr") or {}).get("on")) and svc.get("kind") == KIND


def run_extra(svc: dict) -> tuple[list[str], dict]:
    return (["-v", f"{volume(svc['name'])}:{MOUNT}"], dict(SETTINGS)) if on(svc) else ([], {})


# ------------------------------------------------------------------------------------------ the log on disk
def segments(root: str) -> list[tuple[str, float, int]]:
    out = []
    with contextlib.suppress(FileNotFoundError):
        for e in os.scandir(os.path.join(root, ARCHIVE_DIR)):
            if FILE_RE.match(e.name) and e.is_file(follow_symlinks=False):
                st = e.stat(follow_symlinks=False)
                out.append((e.name, st.st_mtime, st.st_size))
    return sorted(out, key=lambda x: number(x[0]))


def number(name) -> int:
    m = FILE_RE.match(str(name or ""))
    return int(m[1]) if m else -1


def _start(base: dict) -> int:
    return number(base.get("start_file"))


def spans(root: str) -> list[dict]:
    return moments.spans({number(n): at for n, at, _ in segments(root)}, moments.bases(root), _start)


def window(root: str) -> dict:
    return moments.window(root, segments, spans)


def reachable(root: str, target: dt.datetime) -> dict:
    return moments.reachable(spans(root), target)


# event types (MariaDB's log_event.h) that begin or end a group, or say something of the file
_QUERY, _XID, _FORMAT, _XA_PREPARE, _GTID, _GTID_LIST, _QUERY_ZIP = 2, 16, 15, 38, 162, 163, 165
_OF_THE_FILE = {3, 4, _FORMAT, 161, _GTID_LIST, 164}           # stop, rotate, format, checkpoint, gtid list, encryption


def read(path: str, until: float | None = None, begin: int = 4) -> dict:
    """One file of the log, without its data: what there was before it (`had`), what there is with it (`has`: the last number of each domain), where
    its last whole transaction ends (`end`) and when that began (`last`), whether it is torn after that, and whether it goes on past `until` (`cut`):
    from there on nothing is taken, whatever it says of its time, because it was committed later. From `begin` on: the statements that the replaying
    thread must not run (`hand`, see logwords.py), and the last number of each domain that it does run (`did`)."""
    out = {"had": {}, "has": {}, "end": 4, "last": None, "torn": False, "cut": False, "hand": [], "did": {}}
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        size = os.fstat(fd).st_size
        if f.read(4) != b"\xfebin":
            return {**out, "torn": True}
        group, at, crc = None, 4, 0
        while at + 19 <= size:
            f.seek(at)
            when, kind, _, length, _, _ = struct.unpack("<IBIIIH", f.read(19))
            if length < 19 or at + length > size:
                break
            if kind == _FORMAT:
                f.seek(at + length - 5)
                crc = 4 if f.read(1) == b"\1" else 0
            elif kind == _GTID_LIST:
                body = f.read(length - 19)
                n = struct.unpack_from("<I", body)[0] & 0x0FFFFFFF
                for i in range(min(n, (len(body) - 4) // 16)):
                    domain, _, seq = struct.unpack_from("<IIQ", body, 4 + 16 * i)
                    out["had"][domain] = max(seq, out["had"].get(domain, 0))
                out["has"] = dict(out["had"])
            elif kind == _GTID:
                seq, domain, flags = struct.unpack("<QIB", f.read(13))
                group = {"id": (domain, seq), "alone": bool(flags & 1), "when": when, "at": at}
            if kind not in _OF_THE_FILE and until is not None and when >= until:
                out["cut"] = True
                return out
            if group and group["alone"] and kind in (_QUERY, _QUERY_ZIP) and at >= begin:
                f.seek(at + 19)
                said = logwords.statement(f.read(length - 19 - crc), kind == _QUERY_ZIP)
                do, user, host = logwords.how(said["text"])
                if do != "thread" and (do, user) not in [("as", own) for own in mariadb.OWN]:         # what root made has root's rights, as it had then
                    group["hand"] = {**said, "do": do, "user": user, "host": host}
            at += length
            if group is None:
                continue
            group["when"] = max(group["when"], when)
            if kind in (_XID, _XA_PREPARE) or kind in (_QUERY, _QUERY_ZIP) and (group["alone"] or _ends(f, at)):
                out["has"][group["id"][0]] = group["id"][1]
                if "hand" in group:
                    out["hand"].append({**group["hand"], "at": group["at"], "end": at})
                elif at > begin:
                    out["did"][group["id"][0]] = group["id"][1]
                out.update(end=at, last=max(out["last"] or 0, group["when"]))
                group = None
        out["torn"] = at != size or group is not None
    return out


def _ends(f, at: int) -> bool:
    """A COMMIT or ROLLBACK in words, before the event's checksum or without one: how a transaction ends that touched another engine than InnoDB."""
    f.seek(at - 12)
    tail = f.read(12)
    return any(t.endswith((b"COMMIT", b"ROLLBACK")) for t in (tail, tail[:-4]))


def replay_plan(root: str, base: dict, until: float | None) -> dict:
    """What to give the engine that starts from `base`: `legs`, each (files that follow each other, where to begin in the first, where to end in the
    last), `hand`, the statements in them that its thread does not run, and `at`, the last transaction of each domain that it does. The last file may end
    in the middle of a transaction (lost power: it was never confirmed); one before it may as well, when the next one goes on from there: a leg ends with
    it. Anything else is a hole."""
    legs, hand, did, last, before, cut, n = [], [], {}, None, None, False, _start(base)
    have = {number(name) for name, _, _ in segments(root)}
    names, torn = {number(name): name for name, _, _ in segments(root)}, False
    while n in have and not cut:
        begin = int(base["start_pos"]) if before is None else 4
        r = read(os.path.join(root, ARCHIVE_DIR, names[n]), until, begin)
        if before is not None and r["had"] != before["has"]:
            raise PitrError(f"the log does not go on from {names[n - 1]} to {names[n]}: transactions are missing between them. An earlier moment can be brought back")
        hand += [{**h, "file": names[n]} for h in r["hand"]]
        did.update(r["did"])
        if r["end"] > begin:
            if legs and not torn:
                legs[-1] = ([*legs[-1][0], names[n]], legs[-1][1], r["end"])
            else:
                legs.append(([names[n]], begin, r["end"]))
            last, torn = r["last"] or last, r["torn"]
        before, cut, n = r, r["cut"], n + 1
    return {"legs": legs, "hand": hand, "last": last, "at": did, "torn": bool(before and before["torn"])}


def steps(plan: dict):
    """The legs, each cut where a statement of `hand` stands in it; and those statements, in their place."""
    todo = list(plan["hand"])
    for files, begin, end in plan["legs"]:
        while todo and todo[0]["file"] in files:
            h, i = todo[0], files.index(todo.pop(0)["file"])
            if (i, h["at"]) > (0, begin):
                yield files[:i + 1], begin, h["at"]
            yield h
            files, begin = files[i:], h["end"]
        if len(files) > 1 or end > begin:
            yield files, begin, end


# ------------------------------------------------------------------------------------------ turn on / off
def _writes(p, svc: dict) -> bool:
    return f"--log-bin={SETTINGS['log_bin']}" in moments.started_with(p, svc)


def _as_now(p, svc: dict) -> bool:
    has = moments.started_with(p, svc)
    return all(f"--{k.replace('_', '-')}={v}" in has for k, v in SETTINGS.items())


def init_volume(S, p, name: str, image: str) -> str:
    return moments.init_volume(p, name, KIND, image, UID)


def set_aside(S, p, svc: dict) -> str | None:
    return moments.set_aside(p, svc["name"], svc["image"], UID)


def enable(S, p, ctx, name: str, keep_days: int | None = None, who: str = "cli") -> dict:
    """Turn it on, or change `keep_days`. What was written while it was off is in no log, and the numbers of the files would hide that: an
    archive from before begins its own past (moments.set_aside), and still brings back its own days."""
    svc = S.load(ctx, name)
    if not svc:
        raise PitrError(f"no service {name!r}")
    keep_days = moments.keep(svc, keep_days)
    if svc.get("stopped"):
        raise PitrError(f"{name} is stopped: start it first")
    if not p.container_running(svc["container"]):
        S.start(p, ctx, name, wait=180)              # this command was cut off between the old container and the new one
    vol, was = init_volume(S, p, name, svc["image"]), svc.get("pitr") or {}
    if not _writes(p, svc):
        set_aside(S, p, svc)
    svc["pitr"] = {**({k: was[k] for k in ("copies", "last_base") if k in was}), "on": True, "keep_days": keep_days,
                   "since": was.get("since") if was.get("on") and was.get("since") else p.iso(), "by": who}
    S.save(p, ctx, svc)
    restarted = not was.get("on") or not _as_now(p, svc)
    if restarted:
        _recreate(S, p, ctx, svc)
    bs = moments.bases(_mount(p, svc))
    fresh = not restarted and bs and clock.within(bs[-1].get("done_epoch"), 86400)
    first = {"id": bs[-1]["id"], "kept": True} if fresh else base_backup(S, p, ctx, name)
    ctx.event("service.pitr_on", service=name, keep_days=keep_days, restarted=restarted, by=who)
    return {"service": name, "on": True, "keep_days": keep_days, "restarted": restarted, "base": first, "volume": vol}


def disable(S, p, ctx, name: str, who: str = "cli") -> dict:
    svc = S.load(ctx, name)
    if not svc or not on(svc) and not _writes(p, svc):
        raise PitrError(f"{name}: point-in-time recovery is not on")
    svc["pitr"] = {**(svc.get("pitr") or {}), "on": False, "off_since": p.iso(), "off_by": who}
    S.save(p, ctx, svc)
    _recreate(S, p, ctx, svc)
    ctx.event("service.pitr_off", service=name, by=who)
    return {"service": name, "on": False, "volume_kept": volume(name),
            "note": f"the archive stays in {volume(name)} until you remove the volume; nightly backups still cover the service"}


# ------------------------------------------------------------------------------------------ base backups
# its working files are on the archive's disk, not in memory: with much written meanwhile they are as large as that
BASE = """set -e; umask 077; d=$1; mkdir "$d" "$d/work"; cat > /tmp/my.cnf
mariadb-backup --defaults-file=/tmp/my.cnf --backup --datadir="$2" --stream=mbstream --target-dir="$d/work" --tmpdir="$d/work" --extra-lsndir="$d" 2> /tmp/said |
  gzip -1 > "$d/base.mb.gz" || { grep -iE 'error|fatal|killed' /tmp/said | tail -n 5 >&2; exit 1; }
rm -rf "${d:?}/work"; sync "$d"/*"""


def base_backup(S, p, ctx, name: str) -> dict:
    svc = S.load(ctx, name)
    if not svc or not on(svc):
        raise PitrError(f"{name}: point-in-time recovery is not on (pctl service pitr {name} on)")
    t0, root = time.time(), _mount(p, svc)
    sid, c = moments.new_id(root), f"{svc['container']}-base"
    dest = f"{MOUNT}/{BASE_DIR}/{sid}"
    p.run(["docker", "rm", "-f", c], check=False)          # of a run that was cut off
    _half(p, root, svc)
    admin = S._open(p, ctx, S.secret_dir(ctx) / name / "admin.age").strip()
    cnf = f"[client]\nuser=paas-backup\npassword={admin}\nhost=127.0.0.1\nport=3306\n"
    r = making.named(p, ["docker", "run", "--rm", "-i", "--name", c, "--label", "paas.step=true", "--network", f"container:{svc['container']}", "--user", f"{UID}:{UID}", "--read-only",
                        "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--memory", "256m", "--memory-swap", "256m", "--pids-limit", "64", "--tmpfs", "/tmp",
                        "-v", f"{svc['volume']}:/data:ro", "-v", f"{volume(name)}:{MOUNT}", "--entrypoint", "bash", svc["image"], "-o", "pipefail", "-c",
                        BASE, "base", dest, mariadb.DATA], input=cnf, check=False, timeout=6 * 3600)
    try:
        if r.returncode != 0:
            raise PitrError((r.stderr or "").strip()[-300:] or f"mariadb-backup ended with {r.returncode}")
        info = safefs.read_text(os.path.join(root, BASE_DIR, sid, "mariadb_backup_info"))
        m = re.search(r"^binlog_pos = filename '(bin\.[0-9]{6,10})', position '([0-9]{1,12})'", info, re.M)
        if not m:
            raise PitrError("it does not say where in the log it ends")
    except (PitrError, OSError) as e:
        _half(p, root, svc)
        ctx.event("service.pitr_failed", service=name, stage="base", error=str(e)[-300:])
        raise PitrError(f"{name}: base backup failed: {e}") from e
    done = dt.datetime.now(dt.timezone.utc)
    size: int | None = 0
    try:
        size = sum(f.stat(follow_symlinks=False).st_size for f in os.scandir(os.path.join(root, BASE_DIR, sid)))
    except OSError:                    # shown only: unknown, never 0 bytes
        size = None
    rec = {"start_file": m[1], "start_pos": int(m[2]), "done": iso(done), "done_epoch": done.timestamp(), "bytes": size, "seconds": round(time.time() - t0, 1),
           "version": svc.get("version")}
    p.run(["docker", "exec", "-i", svc["container"], "sh", "-c", f"cat > {dest}/backup.json.tmp && mv {dest}/backup.json.tmp {dest}/backup.json"], input=json.dumps(rec))
    svc = S.load(ctx, name)
    svc["pitr"]["last_base"] = {"id": sid, **rec}
    S.save(p, ctx, svc)
    return {"id": sid, **rec}


def _half(p, root: str, svc: dict) -> None:
    """Base backups that never came to their end: with no record they lead nowhere."""
    with contextlib.suppress(OSError):
        for n in sorted(os.listdir(os.path.join(root, BASE_DIR))):
            if moments.BASE_RE.match(n) and not os.path.lexists(os.path.join(root, BASE_DIR, n, "backup.json")):
                p.run(["docker", "exec", svc["container"], "rm", "-rf", f"{MOUNT}/{BASE_DIR}/{n}"], check=False)


def maintain(S, p, ctx, name: str, max_age_h: float = 20) -> dict:
    """Nightly, before the host backup: a new base backup when the newest is older than max_age_h, then what is older than keep_days goes. The engine
    itself takes the log's files away: it keeps a list of them."""
    svc = S.load(ctx, name)
    if not svc or not on(svc) or svc.get("stopped"):
        return {"skipped": True}
    root, made = _mount(p, svc), None
    if moments.due(root, spans, max_age_h):
        made = base_backup(S, p, ctx, name)
    if why := clock.doubt(p, ctx):
        return {"base": made, "kept_all": why}
    gone, first = moments.old_ones(root, int(svc["pitr"].get("keep_days") or moments.DEFAULT_KEEP_DAYS), time.time(), _start)
    before = len(segments(root))
    if first and any(number(n) < _start(first) for n, _, _ in segments(root)):
        mariadb.sql(p, svc["container"], f"PURGE BINARY LOGS TO {mariadb.lit(first['start_file'])};")
    return {"base": made, "bases_removed": gone, "segments_removed": before - len(segments(root))}


# ------------------------------------------------------------------------------------------ status
def status(S, p, ctx, name: str) -> dict:
    """As pitr.status: what cannot be read is said to be unknown."""
    svc = S.load(ctx, name)
    if not svc:
        raise PitrError(f"no service {name!r}")
    out = {"service": name, "on": on(svc), **{k: (svc.get("pitr") or {}).get(k) for k in ("keep_days", "since")}}
    if not on(svc):
        return out
    try:
        out.update(moments.recorded(S, p, ctx, name) if p.in_broker() else moments.reading(p, svc, window))
    except Exception as e:  # noqa: BLE001
        out["unread"] = f"the archive: {str(e).strip()[:200] or type(e).__name__}"
    try:
        got = mariadb.rows(p, svc["container"], "SELECT @@log_bin, COALESCE(@@log_bin_basename, ''), @@sync_binlog; SHOW BINLOG STATUS;")
        out["writing"] = got[0] == ["1", SETTINGS["log_bin"], "1"]
        out["now_in"] = got[1][0] if len(got) > 1 else None
    except Exception as e:  # noqa: BLE001
        out["unasked"] = f"the engine: {str(e).strip()[:200] or type(e).__name__}"
    out["findings"] = findings(out)
    return out


def findings(st: dict) -> list[dict]:
    if not st.get("on"):
        return []
    out = moments.unknown_finding(st)
    if st.get("writing") is False:
        out.append({"severity": "high", "title": "The engine writes no log", "observations": ["it runs with other settings than its record has"],
                    "why": "What is written now cannot be brought back to a moment.", "action": f"pctl service pitr {st['service']} on (restarts the engine: seconds)"})
    return out + moments.hole_finding(st, "A part of the log") + moments.room_finding(st) + moments.base_finding(st, "log")


# ------------------------------------------------------------------------------------------ restore
def _archive_up_to(S, p, svc: dict, root: str, target: dt.datetime, wait: int = 30) -> None:
    """A time after the last write: the engine begins a new file, and says with it that nothing was written until now."""
    sp = spans(root)
    if sp and target.timestamp() > sp[-1]["to_epoch"] and p.container_running(svc["container"]):
        with contextlib.suppress(p.PctlError, OSError):           # an engine that does not answer has nothing more to give
            mariadb.sql(p, svc["container"], "FLUSH BINARY LOGS;", timeout=wait)


RELAY = f"{mariadb.TMP}/relay"             # what a replica would have fetched: here, links to the files of the archive
REFUSED, SAID = 500, 20000      # statements of a log that may be left out of it; lines of what the engine says that are read
_UNLIKE = re.compile(r" \[Warning\] Slave SQL: Could not execute \w+ event on table (.{3,140}?); ")
UNPACK = """set -e; umask 077; mkdir "$2" "$3" "$3/relay"; gzip -dc "$1/base.mb.gz" | mbstream -x -C "$2"
mariadb-backup --prepare --use-memory=64M --target-dir="$2" > /tmp/said 2>&1 || { tail -n 5 /tmp/said >&2; exit 1; }
from=$4; cd "$3/relay"; shift 4; for f; do ln -s "$from/$f" "$f"; echo "$PWD/$f"; done > replay.index"""


def recover(S, p, svc: dict, folder: str, target: dt.datetime | None, vol: str, labels: list[str], run: list[str], timeout: int, listen: str = "",
            tail: str | None = None) -> dict:
    """The service as it was at `target`, or at the end of its log (None), in the new volume `vol`, served by the engine that `run` describes and nobody
    reaches (pitr.recover). A base that cannot be read is not the end: the one before it gives the same after a longer replay. `listen` and `tail` are
    PostgreSQL's: here an app's login works over the socket too, and the log has all there is."""
    root = os.path.join(_mount(p, svc), folder)
    span = reachable(root, target) if target else (spans(root) or [None])[-1]
    if not span:
        raise PitrError("there is no finished base backup to start from")
    near, bad, c, deadline = moments.starts(root, span, target)[:3], [], run[run.index("--name") + 1], time.time() + timeout
    for base in near:
        try:
            plan = replay_plan(root, base, target.timestamp() if target else None)
            out = _play(S, p, svc, os.path.join(MOUNT, folder).rstrip("/"), base, plan, vol, labels, run, deadline)
            return {"base": base["id"], "base_done": base["done"], "replayed_until": iso(moments.at(plan["last"])) if plan["last"] else base["done"], "past_the_target": False,
                    "span": span, **({"unusable": bad} if bad else {}), **({"left_out": out} if out else {})}
        except (PitrError, p.PctlError, OSError) as e:
            if base is near[-1] or time.time() > deadline:
                raise PitrError(str(e)) from e
            bad.append(f"the base backup {base['id']}: {str(e).strip()[-200:]}")
            making.remove(p, [c], [vol])
    raise PitrError(f"no base backup finished before {iso(target)}" if target else "there is no finished base backup to start from")


def _play(S, p, svc: dict, at: str, base: dict, plan: dict, vol: str, labels: list[str], run: list[str], deadline: float) -> list[str]:
    c, memory, wal = run[run.index("--name") + 1], S.mb(p, svc["memory"]), ["-v", f"{volume(svc['name'])}:{MOUNT}:ro"]
    p.run(["docker", "volume", "create", *labels, vol])
    p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "-v", f"{vol}:/d",
           "--entrypoint", "chown", svc["image"], f"{UID}:{UID}", "/d"])
    p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--user", f"{UID}:{UID}", "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL",
           "--memory", f"{max(256, memory)}m", "-v", f"{vol}:/data", *wal, "--entrypoint", "bash", svc["image"], "-o", "pipefail", "-c",
           UNPACK, "unpack", f"{at}/{BASE_DIR}/{base['id']}", mariadb.DATA, mariadb.TMP, f"{at}/{ARCHIVE_DIR}", *(f for files, _, _ in plan["legs"] for f in files)],
          timeout=6 * 3600)
    # another number than the engine's that wrote the log: a replica passes over what it takes for its own
    making.named(p, [*mariadb.isolated(svc, run, vol, UID, memory, *wal), "--server-id=2", f"--relay-log={RELAY}/replay", "--relay-log-purge=OFF", "--skip-slave-start",
                    "--innodb-strict-mode=OFF",                       # an app may have switched it off for itself, and that is in no log
                    # a row that is not there is no reason to stop for every other database: a table in memory is empty in the base (_unlike names the rest)
                    "--slave-exec-mode=IDEMPOTENT", "--log-warnings=2"])
    mariadb.ready(p, c, wait=600)
    mariadb.upgraded(p, c)
    out = apply_plan(p, c, plan, deadline) + _unlike(p, c)
    # it is nobody's replica: what the log has of events the thread put down as another server's to run
    mariadb.sql(p, c, "RESET SLAVE ALL; SET GLOBAL gtid_slave_pos = ''; UPDATE mysql.event SET status = 'ENABLED' WHERE status = 'SLAVESIDE_DISABLED';")
    p.run(["docker", "exec", c, "rm", "-rf", RELAY])
    return out


def apply_plan(p, c: str, plan: dict, deadline: float) -> list[str]:
    """The log, up to where the plan ends; what of it could not be brought back."""
    out: list[str] = []
    for step in steps(plan):
        if isinstance(step, dict):
            if why := _as_its_login(p, c, step):
                out.append(f"{step['text'][:200].decode(errors='replace')} ({step['file']}, {step['at']}): {why}")
            continue
        files, begin, end = step
        mariadb.sql(p, c, f"CHANGE MASTER TO MASTER_HOST='none', MASTER_USE_GTID=no, RELAY_LOG_FILE={mariadb.lit(files[0])}, RELAY_LOG_POS={begin};\n"
                          f"START SLAVE SQL_THREAD UNTIL RELAY_LOG_FILE={mariadb.lit(files[-1])}, RELAY_LOG_POS={end};")
        _applied(p, c, files[-1], end, deadline, out)
    if plan["at"]:
        got = {int(d): int(seq) for d, _, seq in (x.split("-") for x in mariadb.rows(p, c, "SELECT @@gtid_slave_pos;")[0][0].split(",") if x)}
        if got != plan["at"]:
            raise PitrError(f"the engine stands at {got} of its log, and its files go to {plan['at']}")
    return out


def _as_its_login(p, c: str, h: dict) -> str:
    """A statement that the thread must not run (logwords.py), run by the login it was written for: nothing in it has more than that login's rights, and
    there is no way back from SET SESSION AUTHORIZATION. Why it could not be; "" when it was."""
    if h["do"] == "pass":
        return ""
    user, host = h["user"], h["host"]
    if h["do"] == "owner":
        if not (may := mariadb.owners(p, {"container": c}, h["db"]) if h["db"] else None):
            return "nobody knows which login ran it"
        user, host = may[0], "%"
    charset, connection = (mariadb.rows(p, c, f"SELECT {name} FROM information_schema.COLLATION_CHARACTER_SET_APPLICABILITY WHERE ID = {int(n)};")[0][0]
                           for name, n in zip(("CHARACTER_SET_NAME", "FULL_COLLATION_NAME"), h["charset"]))
    end = f"${secrets.token_hex(6)}$"                # nothing in the statement can say where it ends (the client takes no longer one)
    first = (f"SET SESSION AUTHORIZATION {mariadb.lit(user)}@{mariadb.lit(host)};\n"
             f"SET SESSION sql_mode = {int(h['mode'])}, character_set_client = {charset}, collation_connection = {connection};\n"
             + (f"USE {mariadb.ident(h['db'])};\n" if h["db"] else "") + f"DELIMITER {end}\n")
    r = p.run([*mariadb.client(c), f"--default-character-set={charset}", "--binary-mode"], input=first.encode() + h["text"] + f"\n{end}\n".encode(), binary=True, check=False,
              timeout=600)
    return "" if r.returncode == 0 else p.redact(r.stderr.decode(errors="replace")).strip().rpartition("\n")[2][:300]


def _applied(p, c: str, file: str, end: int, deadline: float, out: list[str]) -> None:
    """Until the thread stands where it was to end. It looks at that before each event: with none after it, it goes on waiting for more. What one login
    wrote can be refused here although it was not there (its session had settings that no log has: another kind of table by default, which holds more
    columns): that is left out, by name, and the other databases go on. Not when there is no room, nor without end: then it is no single statement."""
    while True:
        (running, error, said, name, pos), *_ = mariadb.rows(
            p, c, "SELECT SLAVE_SQL_RUNNING, LAST_SQL_ERRNO, COALESCE(LAST_SQL_ERROR, ''), RELAY_LOG_FILE, RELAY_LOG_POS FROM information_schema.SLAVE_STATUS;")
        if running == "No" and said and (name, int(pos)) != (file, end) and len(out) < REFUSED and _room(p, c):
            out.append(f"{p.redact(said)[:300]} ({name}, {pos})")
            mariadb.sql(p, c, f"SET GLOBAL sql_slave_skip_counter = 1; START SLAVE SQL_THREAD UNTIL RELAY_LOG_FILE={mariadb.lit(file)}, RELAY_LOG_POS={end};")
            continue
        if running == "No":
            if error != "0" or (name, int(pos)) != (file, end):
                raise PitrError(f"the log was applied up to {name}, {pos}" + (f": {said[:300]}" if said else f", not to {file}, {end}"))
            return
        if (name, int(pos)) == (file, end):
            mariadb.sql(p, c, "STOP SLAVE SQL_THREAD;")
            continue
        if time.time() > deadline:
            raise PitrError(f"the log was not applied in time: it is at {name}, {pos}")
        unittime.going_on()
        time.sleep(0.3)


def _room(p, c: str) -> bool:
    got = p.run(["docker", "exec", c, "df", "-Pm", mariadb.DATA], check=False).stdout.split("\n")
    return len(got) > 1 and int(got[1].split()[3]) >= 64


def _unlike(p, c: str) -> list[str]:
    """The tables in which the log changed or took away rows that were not there, or wrote one that was: from what the engine says of itself."""
    r = p.run(["docker", "logs", "--tail", str(SAID), c], check=False)
    lines = (r.stdout + r.stderr).splitlines()
    seen = collections.Counter(m[1] for ln in lines if (m := _UNLIKE.search(ln)))
    if not seen:
        return []
    held = {f"{d}.{t}" for d, t in mariadb.rows(p, c, "SELECT TABLE_SCHEMA, TABLE_NAME FROM information_schema.TABLES WHERE ENGINE = 'MEMORY';")}     # empty after every start
    return [f"{t}: {n} time{'s' * (n > 1)} the log changed rows that were not there, or wrote ones that were: compare what it holds" for t, n in sorted(seen.items()) if t not in held] + \
        (["the engine said more than was read: other tables may be unlike what they were as well"] if len(lines) >= SAID else [])


def restore(S, p, ctx, name: str, to: str, database: str | None = None, replace: bool = False, confirm: str = "", keep: bool = False, who: str = "cli",
            timeout: int = 3 * 3600, schema_changed_ok: bool = False) -> dict:
    """The service as it was, in an engine of its own that goes away again: what its databases held, and with `database` a copy of that one beside the
    live one."""
    svc = S.load(ctx, name)
    if not svc or not on(svc):
        raise PitrError(f"{name}: point-in-time recovery is not on")
    target = parse_time(to)
    if target > dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=5):
        raise PitrError(f"--to {iso(target)} is in the future")
    if database is not None and database not in (svc.get("databases") or {}):
        raise PitrError(f"{name} has no database {database!r} (pctl service show {name})")
    if replace:
        raise PitrError("--replace: MariaDB cannot give a database another name, so the live one cannot be kept beside the one that takes its place. Without --replace the copy is "
                        f"put beside it; the whole service goes back with: pctl service restore {name} --to {iso(target)} --replace --confirm {name}")
    root = _mount(p, svc)
    if not (folder := archive_at(root, target)):
        _archive_up_to(S, p, svc, root, target)
    reachable(os.path.join(root, folder), target)
    sid, mem = stamp(), p.parse_size(svc["memory"])
    tvol, tname = f"paas-svc-{name}-pitr-{sid.lower()}", f"paas-svc-{name}-pitr"
    moments.room(p, ctx, mem)
    S._undo(p, ctx, "pitr", name)
    p.run(["docker", "rm", "-f", tname], check=False)              # the engine of an earlier --keep; its volume stays
    making.begin(p, ctx, "pitr", name, f"service-{name}", containers=[tname], volumes=[tvol])
    t0, labels = time.time(), ["--label", "paas.platform=true", "--label", f"paas.service-name={name}", "--label", "paas.pitr=true"]
    res = {"service": name, "target": iso(target), **({"archive": folder} if folder else {})}
    try:
        run = ["docker", "run", "-d", "--name", tname, "--network", "none", "--user", f"{UID}:{UID}", "--read-only", "--cap-drop", "ALL", "--security-opt",
               "no-new-privileges:true", "--memory", str(mem), "--memory-swap", str(mem), "--pids-limit", "256", *labels, "--tmpfs", "/tmp"]
        got = recover(S, p, svc, folder, target, tvol, labels, run, timeout)
        res |= {k: v for k, v in got.items() if k not in ("span", "past_the_target")}
        res["seconds_to_recover"] = round(time.time() - t0, 1)
        res["databases"] = {}
        for db in sorted(svc.get("databases") or {}):
            try:                 # one whose tables could not be counted says so, it is not left out
                counts = mariadb.table_counts(p, tname, db)
                res["databases"][db] = {"tables": len(counts), "rows": sum(counts.values())}
            except Exception as e:  # noqa: BLE001
                res["databases"][db] = {"error": f"{type(e).__name__}: {str(e)[:200]}"}
        if database:
            res["copy"] = _copy_back(S, p, ctx, svc, tname, database, sid)
        res["ok"] = True
        ctx.event("service.pitr_restored", service=name, target=res["target"], base=res["base"], database=database, replace=False, by=who)
        return res
    except Exception as e:
        ctx.event("service.pitr_failed", service=name, stage="restore", target=iso(target), error=str(e)[:300])
        raise
    finally:
        if keep and res.get("ok"):
            making.done(ctx, "pitr", name)
            res["kept"] = {"container": tname, "volume": tvol}
        else:
            with contextlib.suppress(S.ServiceError):              # written down, and tried again at the next reconcile
                S._undo(p, ctx, "pitr", name)


def _copy_back(S, p, ctx, svc: dict, tag: str, db: str, sid: str) -> dict:
    """The recovered database beside the live one, made by the login the live one belongs to. What it is to do by the clock is left out: the live one does it."""
    role, live = (svc["databases"][db] or {}).get("role"), mariadb.owners(p, svc, db)
    if not role or live is not None and role not in live:
        raise PitrError(f"{db}: the service record names {role} as its login, MariaDB says it belongs to {', '.join(live or []) or 'nobody'}: refusing to give the copy to either "
                        "(look at the record: pctl service show)")
    new = f"{db}_at_{sid[:13].lower()}"[:60]
    if mariadb.owners(p, svc, new) is not None:
        raise PitrError(f"a database {new} already exists in {svc['name']}")
    t0, c = time.time(), svc["container"]
    pw = S._open(p, ctx, S.secret_dir(ctx) / svc["name"] / "roles" / f"{role}.age").strip()
    give = f"ON {mariadb.ident(mariadb.pattern(new))}.*"
    mariadb.sql(p, c, f"GRANT ALL PRIVILEGES {give} TO {mariadb.lit(role)}@'%';")
    try:
        got = mariadb.seed(S, p, {**svc, "container": tag}, db, new, role, pw, timeout=6 * 3600, into=c)
    except S.ServiceError as e:
        mariadb.sql(p, c, f"REVOKE ALL PRIVILEGES {give} FROM {mariadb.lit(role)}@'%';")
        raise PitrError(f"copying {db} back failed: {e}") from e
    moments.remember_copy(S, p, ctx, svc["name"], new, db, "recovered")
    return {"database": db, "into": new, "kept_as": None, "bytes": got["bytes"], "seconds": round(time.time() - t0, 1),
            "note": f"{new} sits beside {db}; the app still uses {db}. Its login may read and write both; drop it when done: pctl service pitr {svc['name']} drop {new} --confirm {new}"}


def resume(S, p, ctx, name: str | None = None, discard: bool = False) -> list[dict]:
    """Nothing here is done in the place of a live database, so nothing of it can be cut off."""
    return []


def drop(S, p, ctx, name: str, copy: str, confirm: str, who: str = "cli") -> dict:
    """Remove a database that a restore put beside the live ones (only those: never a bound database)."""
    svc = S.load(ctx, name)
    if not svc:
        raise PitrError(f"no service {name!r}")
    copies = moments.droppable(svc, copy, confirm)
    c = svc["container"]
    mariadb.sql(p, c, f"DROP DATABASE IF EXISTS {mariadb.ident(mariadb.checked(copy))};", timeout=600)
    for role in mariadb.owners(p, svc, copy) or []:
        mariadb.sql(p, c, f"REVOKE ALL PRIVILEGES ON {mariadb.ident(mariadb.pattern(copy))}.* FROM {mariadb.lit(role)}@'%';")
    svc["pitr"]["copies"] = [x for x in copies if x["database"] != copy]
    S.save(p, ctx, svc)
    ctx.event("service.pitr_copy_dropped", service=name, database=copy, by=who)
    return {"service": name, "dropped": copy}
