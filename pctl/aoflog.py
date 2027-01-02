"""A Valkey service back to any moment: a copy of every part of its append-only file, and base backups to replay them on.

Valkey writes each change into its append-only file, which has parts: at a rewrite it saves the whole dataset as a new base file and begins the next
part in the instant that base is of. Here the engine also writes the time before the first change of each second, never rewrites by itself, and
leaves what a rewrite has made superfluous (run_extra); root takes the rest over:

    once a minute     what was added to each part goes into the archive; a finished part is compressed there, and only then Valkey removes its own (care)
    when it has grown a rewrite, so that the engine's own files stay small
    every night       a rewrite whose base file is kept (base_backup)

The archive (moments.py) is not mounted in the engine: what gets hold of the engine does not reach the past. Files in archive/, N the engine's number:

    log.N        a part that still grows          log.N.gz     one that is finished
    log.N.sums   what each piece of it was when it was copied: time, place, length, SHA-256

An archive of another engine never continues: what is there is put aside then (moments.set_aside)."""
from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import gzip
import hashlib
import json
import math
import mmap
import os
import re
import shutil
import time

import aside
import clock
import making
import moments
import safefs
import unittime
from moments import ARCHIVE_DIR, BASE_DIR, PitrError, archive_at, iso, parse_time, stamp, volume

KIND, UID, LIVE = "valkey", 10079, "appendonlydir"
SETTINGS = {"aof-timestamp-enabled": "yes", "auto-aof-rewrite-percentage": "0", "aof-disable-auto-gc": "yes"}
PART_RE = re.compile(r"^log\.([0-9]{10})(\.gz)?$")
LINE_RE = re.compile(r"^file (appendonly\.aof\.[0-9]{1,10}\.(base|incr)\.(?:rdb|aof)) seq ([0-9]{1,10}) type ([bhi])$")
KEYS_RE = re.compile(r"^db[0-9]{1,5}:keys=([0-9]{1,15}),", re.M)
PIECE, LAG = 8 << 20, 3                # with appendfsync everysec a write may wait two seconds before it is in the file
GROWN, STANDS = 64 << 20, 1200         # a rewrite is due from here on; an archive that is this old has stopped
_mount = moments.mount


class Another(PitrError):
    """The files are not those of the engine whose log is in the archive."""


def on(svc: dict) -> bool:
    return bool((svc.get("pitr") or {}).get("on")) and svc.get("kind") == KIND


def run_extra(svc: dict) -> tuple[list[str], dict]:
    return [], dict(SETTINGS) if on(svc) else {}


def _as_now(p, svc: dict) -> bool:
    has = moments.started_with(p, svc)
    return all((f"--{k}", v) in zip(has, has[1:]) for k, v in SETTINGS.items())


# ------------------------------------------------------------------------------------------ what the archive holds
def segments(root: str) -> list[tuple[str, float, int]]:
    """(name, until when it is whole, bytes) of each part in the archive, oldest first. A finished one is there once."""
    out: dict[int, tuple[str, float, int]] = {}
    with contextlib.suppress(FileNotFoundError):
        for e in os.scandir(os.path.join(root, ARCHIVE_DIR)):
            if (m := PART_RE.match(e.name)) and e.is_file(follow_symlinks=False) and (m[2] or int(m[1]) not in out):
                st = e.stat(follow_symlinks=False)
                out[int(m[1])] = (e.name, st.st_mtime, st.st_size)
    return [out[n] for n in sorted(out)]


def number(name: str) -> int:
    return int(PART_RE.match(name)[1])


def _start(base: dict) -> int:
    return int(base.get("start_part") or -1)


def spans(root: str) -> list[dict]:
    """moments.spans. Two numbers for each part, the second only for a finished one: nothing follows a part whose end is not in the archive."""
    written = {}
    for name, until, _ in segments(root):
        written[2 * number(name)] = until
        if name.endswith(".gz"):
            written[2 * number(name) + 1] = until
    return moments.spans(written, moments.bases(root), lambda b: 2 * _start(b) if _start(b) > 0 else -1)


def window(root: str) -> dict:
    return moments.window(root, segments, spans)


def reachable(root: str, target: dt.datetime) -> dict:
    return moments.reachable(spans(root), target)


# ------------------------------------------------------------------------------------------ the engine's own files
def _data(p, vol: str) -> str:
    return json.loads(p.run(["docker", "volume", "inspect", vol]).stdout)[0]["Mountpoint"]


def manifest(data: str) -> dict:
    """What Valkey says its files are: `base` (its number and name), `log` (number, name, in use) oldest first, `old`: whether a rewrite left some."""
    try:
        text = safefs.read_bounded(os.path.join(data, LIVE, "appendonly.aof.manifest"), trees={data}).decode("ascii")
    except FileNotFoundError as e:
        raise PitrError("the engine has no append-only file") from e
    base, log, old = None, [], False
    for line in text.splitlines():
        if not (m := LINE_RE.match(line)):
            raise PitrError(f"the engine's list of its append-only files is not understood: {line[:80]!r}")
        old = old or m[4] == "h"
        if m[2] == "incr":
            log.append((int(m[3]), m[1], m[4] == "i"))
        elif m[4] == "b":
            base = (int(m[3]), m[1])
    if not log or not log[-1][2]:
        raise PitrError("the engine's list of its append-only files names none that it writes to")
    return {"base": base, "log": sorted(log), "old": old}


@contextlib.contextmanager
def _alone(root: str, wait: bool = True):
    """One at a time works on the archive; False: another one does."""
    fd = safefs.open_file(os.path.join(root, "lock"), os.O_RDWR | os.O_CREAT, 0o600, {root})
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError:
            yield False
        else:
            yield True
    finally:
        os.close(fd)


# ------------------------------------------------------------------------------------------ from there into the archive
def _text(root: str, n: int) -> str:
    with contextlib.suppress(FileNotFoundError):
        return safefs.read_bounded(os.path.join(root, ARCHIVE_DIR, f"log.{n:010d}.sums"), trees={root}).decode("ascii", "replace")
    return ""


def _pieces(root: str, n: int) -> list[tuple[int, int, int, str]]:
    """(when, place, length, SHA-256) of each piece of a part, as they were copied. A line that a crash cut off ends it."""
    out: list[tuple[int, int, int, str]] = []
    with contextlib.suppress(ValueError):
        for line in _text(root, n).splitlines():
            when, place, length, digest = line.split(" ")
            if len(digest) != 64 or int(place) != (out[-1][1] + out[-1][2] if out else 0):
                break
            out.append((int(when), int(place), int(length), digest))
    return out


def _sha(fd: int, place: int, length: int) -> str:
    return hashlib.sha256(_all(fd, place, length)).hexdigest()


def _all(fd: int, place: int, length: int) -> bytes:
    out = b""
    while len(out) < length and (b := os.pread(fd, length - len(out), place + len(out))):
        out += b
    return out


def _follow(root: str, src: str, data: str, n: int, now: float, only_more: bool) -> int:
    """What part `n` of the engine has and the archive has not, piece by piece. The last piece is compared first: after a power cut the engine
    takes away the half of a change it finds at the end, and goes on writing in that place. More than that is not the same log any more."""
    dst, sums = (os.path.join(root, ARCHIVE_DIR, f"log.{n:010d}{x}") for x in ("", ".sums"))
    have, came = _pieces(root, n), 0
    with contextlib.suppress(FileNotFoundError):
        have = [x for x in have if x[1] + x[2] <= os.stat(dst, follow_symlinks=False).st_size]
    fd = safefs.open_read(src, trees={data})
    try:
        size, same = os.fstat(fd).st_size, list(have)
        while same and _sha(fd, same[-1][1], same[-1][2]) != same[-1][3] and len(have) - len(same) < 2:
            same.pop()
        if have and (only_more and same != have or not same and _first(root, n) != _all(fd, 0, 32)[:len(_first(root, n))]
                     or same and _sha(fd, same[-1][1], same[-1][2]) != same[-1][3]):
            raise Another(f"part {n} of the engine's log is not the one that is in the archive")
        end = same[-1][1] + same[-1][2] if same else 0
        if (text := "".join(f"{w} {a} {b} {s}\n" for w, a, b, s in same)) != _text(root, n):      # also a line that was cut off
            safefs.write_atomic(sums, text, {root})
        with safefs.fopen(dst, "ab", {root}) as out, safefs.fopen(sums, "a", {root}) as said:
            os.ftruncate(out.fileno(), end)
            while end < size and (piece := _all(fd, end, min(PIECE, size - end))):
                out.write(piece)
                out.flush()
                os.fsync(out.fileno())
                said.write(f"{int(now)} {end} {len(piece)} {hashlib.sha256(piece).hexdigest()}\n")
                said.flush()
                end, came = end + len(piece), came + len(piece)
                unittime.going_on()
            if came:
                os.fsync(said.fileno())
            os.utime(out.fileno(), (now, now))
    finally:
        os.close(fd)
    return came


def _first(root: str, n: int) -> bytes:
    """The time of its first change, and how that begins."""
    with contextlib.suppress(FileNotFoundError), safefs.ropen(os.path.join(root, ARCHIVE_DIR, f"log.{n:010d}"), "rb") as f:
        return f.read(32)
    return b""


def _finish(root: str, src: str, data: str, n: int) -> None:
    """A part that has come to its end, compressed. A piece the disk has changed since it was copied is taken from the engine's own once more."""
    plain = os.path.join(root, ARCHIVE_DIR, f"log.{n:010d}")
    fd, tmp = safefs.open_read(src, trees={data}), f"{plain}.gz.new"
    try:
        with safefs.ropen(plain, "rb") as f, safefs.fopen(tmp, "wb", {root}) as raw, gzip.GzipFile("", "wb", 1, raw, 0) as out:
            for _when, place, length, digest in _pieces(root, n):
                piece = _all(f.fileno(), place, length)
                if hashlib.sha256(piece).hexdigest() != digest and hashlib.sha256(piece := _all(fd, place, length)).hexdigest() != digest:
                    raise PitrError(f"part {n} of the log is damaged at byte {place}, in the archive and in the engine")
                out.write(piece)
                unittime.going_on()
        with safefs.ropen(tmp, "rb") as f:
            os.fsync(f.fileno())
        wrote = os.fstat(fd).st_mtime                # its last change: what came after it is in the next part
    finally:
        os.close(fd)
    os.utime(tmp, (wrote, wrote), follow_symlinks=False)
    os.replace(tmp, f"{plain}.gz")
    os.unlink(plain)


def copy_log(root: str, data: str, only_more: bool = False) -> dict:
    """Everything the engine's files have and the archive has not. Files alone: it also takes what an engine that no longer runs has left (`only_more`:
    nothing in the archive changes for it). The engine's own list of them, as it was then."""
    now, m = time.time() - LAG, manifest(data)
    have, starts = {number(n): n for n, _, _ in segments(root)}, [s for b in moments.bases(root) if (s := _start(b)) > 0]
    if m["log"][-1][0] < (newest := max([*have, *starts], default=0)):
        raise Another(f"the engine is at part {m['log'][-1][0]} of its log, the archive at {newest}")
    since = min(starts, default=next(n for n, _, used in m["log"] if used))      # nothing before a base is of any use
    for n, file, _ in m["log"]:
        if n < since or have.get(n, "").endswith(".gz"):
            continue
        src = os.path.join(data, LIVE, file)
        _follow(root, src, data, n, now, only_more)
        if n != m["log"][-1][0]:
            _finish(root, src, data, n)
    return m


# ------------------------------------------------------------------------------------------ every minute
def _persistence(S, p, ctx, svc: dict) -> dict:
    return dict(x.split(":", 1) for x in S._vk(p, ctx, svc, "INFO", "persistence").split() if ":" in x)


def _rewriting(info: dict) -> bool:
    return "1" in (info.get("aof_rewrite_in_progress"), info.get("aof_rewrite_scheduled"))


def care(S, p, ctx, svc: dict) -> dict:
    """What was written since the last minute, into the archive; then the engine may remove what it no longer needs, and rewrites its file when that has
    grown. After a part that is lost, or with the files of another engine, a new base backup begins at once."""
    root, data, name = _mount(p, svc), _data(p, svc["volume"]), svc["name"]
    with _alone(root, wait=False) as mine:
        if not mine:
            return {"busy": True}
        try:
            m = copy_log(root, data)
        except Another as e:
            old = moments.set_aside(p, name, svc["image"], 0)
            ctx.event("service.pitr_failed", service=name, stage="log", error=f"{e}; the archive until now is kept as {old}, and a new one begins")
            m = copy_log(root, data)
        if m["old"]:                                  # all of it is in the archive, or older than what a base needs
            S._vk(p, ctx, svc, "CONFIG", "SET", "aof-disable-auto-gc", "no")
            S._vk(p, ctx, svc, "CONFIG", "SET", "aof-disable-auto-gc", "yes")
        used = [os.stat(os.path.join(data, LIVE, f), follow_symlinks=False).st_size for _, f, u in m["log"] if u]
        base = os.stat(os.path.join(data, LIVE, m["base"][1]), follow_symlinks=False).st_size if m["base"] else 0
        rewrite = False
        if sum(used) > max(GROWN, base):
            info = _persistence(S, p, ctx, svc)
            rewrite = not _rewriting(info) and (info.get("aof_last_bgrewrite_status") == "ok" or len(used) < 4)        # one that fails is not tried every minute
            if rewrite:
                S._vk(p, ctx, svc, "-e", "BGREWRITEAOF")
    bs = moments.bases(root)
    begun = bs[-1].get("done_epoch") if bs else parse_time(svc["pitr"]["since"]).timestamp()
    if (not bs or any("beyond" in s for s in spans(root)[-1:])) and not clock.within(begun, 3600) and not _underway(p, name):
        return {"rewrite": rewrite, "base": moments.base_by_itself(p, name)}
    return {"rewrite": rewrite}


def _underway(p, name: str) -> bool:
    return p.run(["systemctl", "show", "-p", "ActiveState", "--value", f"paas-base-{name}.service"], check=False).stdout.strip() in ("active", "activating")


def care_all(S, p, ctx) -> int:
    n = 0
    for svc in S.all_services(ctx):
        if on(svc) and not svc.get("stopped") and p.container_running(svc["container"]):
            with aside.part(p, ctx, f"the log of {svc['name']}"):
                care(S, p, ctx, svc)
                n += 1
    return n


# ------------------------------------------------------------------------------------------ turn on / off
def init_volume(S, p, name: str, image: str) -> str:
    return moments.init_volume(p, name, KIND, image, 0)


def set_aside(S, p, svc: dict) -> str | None:
    with _alone(_mount(p, svc)):
        return moments.set_aside(p, svc["name"], svc["image"], 0)


def enable(S, p, ctx, name: str, keep_days: int | None = None, who: str = "cli") -> dict:
    """Turn it on, or change `keep_days`. While it was off nothing said when a change was made: an archive from before begins its own past."""
    svc = S.load(ctx, name)
    if not svc:
        raise PitrError(f"no service {name!r}")
    if svc.get("mode") == "cache":
        raise PitrError(f"{name} is a cache: it throws away what it holds when it is full, so there is nothing to bring back")
    keep_days = moments.keep(svc, keep_days)
    if svc.get("stopped"):
        raise PitrError(f"{name} is stopped: start it first")
    if not p.container_running(svc["container"]):
        S.start(p, ctx, name, wait=180)              # this command was cut off between the old container and the new one
    vol, was = init_volume(S, p, name, svc["image"]), svc.get("pitr") or {}
    restarted = not was.get("on") or not _as_now(p, svc)
    if restarted:
        set_aside(S, p, svc)
    svc["pitr"] = {**({k: was[k] for k in ("last_base",) if k in was}), "on": True, "keep_days": keep_days,
                   "since": was.get("since") if was.get("on") and was.get("since") else p.iso(), "by": who}
    S.save(p, ctx, svc)
    if restarted:
        moments.recreate(S, p, ctx, svc)
    bs = moments.bases(_mount(p, svc))
    fresh = not restarted and bs and clock.within(bs[-1].get("done_epoch"), 86400)
    first = {"id": bs[-1]["id"], "kept": True} if fresh else base_backup(S, p, ctx, name)
    ctx.event("service.pitr_on", service=name, keep_days=keep_days, restarted=restarted, by=who)
    return {"service": name, "on": True, "keep_days": keep_days, "restarted": restarted, "base": first, "volume": vol}


def disable(S, p, ctx, name: str, who: str = "cli") -> dict:
    svc = S.load(ctx, name)
    if not svc or not on(svc) and not _as_now(p, svc):
        raise PitrError(f"{name}: point-in-time recovery is not on")
    svc["pitr"] = {**(svc.get("pitr") or {}), "on": False, "off_since": p.iso(), "off_by": who}
    S.save(p, ctx, svc)
    moments.recreate(S, p, ctx, svc)
    ctx.event("service.pitr_off", service=name, by=who)
    return {"service": name, "on": False, "volume_kept": volume(name),
            "note": f"the archive stays in {volume(name)} until you remove the volume; nightly backups still cover the service"}


# ------------------------------------------------------------------------------------------ base backups
def base_backup(S, p, ctx, name: str) -> dict:
    svc = S.load(ctx, name)
    if not svc or not on(svc):
        raise PitrError(f"{name}: point-in-time recovery is not on (pctl service pitr {name} on)")
    t0, root, data = time.time(), _mount(p, svc), _data(p, svc["volume"])
    for n in _half(root):
        shutil.rmtree(os.path.join(root, BASE_DIR, n), ignore_errors=True)
    sid = moments.new_id(root)
    try:
        rec = _base(S, p, ctx, svc, root, data, sid) | {"seconds": round(time.time() - t0, 1), "version": svc.get("version")}
        safefs.write_atomic(os.path.join(root, BASE_DIR, sid, "backup.json"), json.dumps(rec), {root})
        with _alone(root), contextlib.suppress(Another):            # what follows it; the files of another engine are care()'s to see to
            copy_log(root, data)
    except (PitrError, p.PctlError, OSError) as e:
        shutil.rmtree(os.path.join(root, BASE_DIR, sid), ignore_errors=True)
        ctx.event("service.pitr_failed", service=name, stage="base", error=str(e)[-300:])
        raise PitrError(f"{name}: base backup failed: {e}") from e
    svc = S.load(ctx, name)
    svc["pitr"]["last_base"] = {"id": sid, **rec}
    S.save(p, ctx, svc)
    return {"id": sid, **rec}


def _base(S, p, ctx, svc: dict, root: str, data: str, sid: str) -> dict:
    """The base file of a rewrite that ends from now on, and the part of the log that began with it."""
    before = manifest(data)["base"]
    if not _rewriting(_persistence(S, p, ctx, svc)):
        S._vk(p, ctx, svc, "-e", "BGREWRITEAOF")
    end = time.time() + 6 * 3600
    while manifest(data)["base"] == before:
        info = _persistence(S, p, ctx, svc)
        if not _rewriting(info) and manifest(data)["base"] == before:
            raise PitrError(f"the engine could not write its dataset (aof_last_bgrewrite_status: {info.get('aof_last_bgrewrite_status')}): is the disk or its memory full?")
        if time.time() > end:
            raise PitrError("the engine did not write its dataset within six hours")
        unittime.going_on()
        time.sleep(0.2)
    with _alone(root):
        m = manifest(data)
        fd = safefs.open_read(os.path.join(data, LIVE, m["base"][1]), trees={data})             # open, it stays whatever Valkey removes
    try:
        size, wrote = os.fstat(fd).st_size, os.fstat(fd).st_mtime
        digest, at, file = hashlib.sha256(), 0, "base." + m["base"][1].rpartition(".")[2]
        safefs.prepare_dir(os.path.join(root, BASE_DIR, sid), {root}, 0o700)
        with safefs.fopen(os.path.join(root, BASE_DIR, sid, file), "wb", {root}) as out:
            while piece := _all(fd, at, PIECE):
                digest.update(piece)
                out.write(piece)
                at += len(piece)
                unittime.going_on()
            out.flush()
            os.fsync(out.fileno())
        if at != size:
            raise PitrError(f"the engine's base file has {size} bytes, {at} were read")
    finally:
        os.close(fd)
    # it is of the instant its rewrite began, and was written after that: from the end of its writing on, everything in it has happened
    done = math.ceil(wrote)
    return {"file": file, "start_part": next(n for n, _, used in m["log"] if used), "done": iso(moments.at(done)), "done_epoch": done, "bytes": size,
            "sha256": digest.hexdigest()}


def _half(root: str) -> list[str]:
    """Base backups that never came to their end: with no record they lead nowhere."""
    with contextlib.suppress(OSError):
        return [n for n in os.listdir(os.path.join(root, BASE_DIR))
                if moments.BASE_RE.match(n) and not os.path.lexists(os.path.join(root, BASE_DIR, n, "backup.json"))]
    return []


def maintain(S, p, ctx, name: str, max_age_h: float = 20) -> dict:
    """Nightly, before the host backup: a new base backup when the newest is older than max_age_h, then what is older than keep_days goes."""
    svc = S.load(ctx, name)
    if not svc or not on(svc) or svc.get("stopped"):
        return {"skipped": True}
    root, made = _mount(p, svc), None
    if moments.due(root, spans, max_age_h):
        made = base_backup(S, p, ctx, name)
    if why := clock.doubt(p, ctx):
        return {"base": made, "kept_all": why}
    with _alone(root):
        gone, first = moments.old_ones(root, int(svc["pitr"].get("keep_days") or moments.DEFAULT_KEEP_DAYS), time.time(), _start)
        useless = [number(n) for n, _, _ in segments(root) if first and number(n) < _start(first)]
        for n in useless:
            for x in ("", ".gz", ".sums"):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(os.path.join(root, ARCHIVE_DIR, f"log.{n:010d}{x}"))
    return {"base": made, "bases_removed": gone, "segments_removed": len(useless)}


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
    if not svc.get("stopped"):
        out["writing"] = _as_now(p, svc)
    out["findings"] = findings(out)
    return out


def findings(st: dict) -> list[dict]:
    if not st.get("on"):
        return []
    out, w, name = moments.unknown_finding(st), st.get("window") or {}, st["service"]
    if st.get("writing") is False:
        out.append({"severity": "high", "title": "The engine's log cannot be kept", "observations": ["it runs with other settings than its record has"],
                    "why": "What is written now cannot be brought back to a moment.", "action": f"pctl service pitr {name} on (restarts the engine: seconds)"})
    elif st.get("writing") and w.get("to") and not w.get("beyond") and time.time() - parse_time(w["to"]).timestamp() > STANDS:
        out.append({"severity": "high", "title": "The archive for point-in-time recovery stands still", "observations": [f"it ends at {w['to']}"],
                    "why": "The server copies the engine's log once a minute. What was written since is in the engine alone, whose disk files also grow until then.",
                    "action": "systemctl status paas-metrics.timer; pctl metrics collect says what is in the way"})
    return out + moments.hole_finding(st, "A part of the log") + moments.room_finding(st) + moments.base_finding(st, "log")


# ------------------------------------------------------------------------------------------ restore
def _archive_up_to(S, p, svc: dict, root: str, target: dt.datetime, wait: int = 30) -> None:
    """A time after the last minute's copy: what the engine has written since is copied now."""
    sp = spans(root)
    if sp and target.timestamp() > sp[-1]["to_epoch"]:
        with contextlib.suppress(PitrError, p.PctlError, OSError):           # a volume that cannot be read has nothing more to give
            time.sleep(min(LAG + 1.0, max(0.0, target.timestamp() + LAG - time.time())))
            with _alone(root):
                copy_log(root, _data(p, svc["volume"]), only_more=True)


def read(path: str, until: float | None = None) -> dict:
    """Where a part of the log has to end: before the first change after `until`, or before one that is not whole. A transaction is one change.
    {"end": that place, "last": the time of the last change before it, "cut": whether anything came after `until`}"""
    at, last, multi, cut = 0, None, None, False
    with safefs.ropen(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        if not size:
            return {"end": 0, "last": None, "cut": False}
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            while at < size:
                nl = m.find(b"\r\n", at, at + 1024)
                if nl < 0 and size - at < 1024:
                    break
                if m[at] == 35:                                        # "#", of which one gives the time
                    if m[at + 1:at + 4] == b"TS:":
                        t = _number(m, at + 3, nl)
                        if until is not None and t > until:
                            cut = True
                            break
                        last = t
                    at = nl + 2
                    continue
                if m[at] != 42:                                        # "*", the number of its words
                    raise PitrError(f"the log is damaged at byte {at}")
                place, word = nl + 2, b""
                for i in range(_number(m, at, nl)):
                    nl = m.find(b"\r\n", place, place + 32)
                    if nl < 0 and size - place < 32 or (place := nl + 4 + _number(m, place, nl)) > size:
                        place = size + 1
                        break
                    if not i and place - nl <= 9:
                        word = m[nl + 2:place - 2].upper()
                if place > size:
                    break
                if word == b"MULTI" and multi is None:
                    multi = at
                elif word == b"EXEC":
                    multi = None
                at = place
    return {"end": at if multi is None else multi, "last": last, "cut": cut}


def _number(m, at: int, end: int) -> int:
    if end < 0 or not (digits := m[at + 1:end]).isdigit():
        raise PitrError(f"the log is damaged at byte {at}")
    return int(digits)


def _unpack(root: str, name: str, dest: str, vol: str) -> None:
    """A part as the engine wrote it. Each piece is what it was when it was copied, or this restore says that it is not."""
    n = number(name)
    try:
        with safefs.ropen(os.path.join(root, ARCHIVE_DIR, name), "rb") as raw, safefs.fopen(dest, "wb", {vol}) as out:
            f = gzip.GzipFile(fileobj=raw) if name.endswith(".gz") else raw
            for _when, place, length, digest in _pieces(root, n):
                piece = f.read(length)
                if hashlib.sha256(piece).hexdigest() != digest:
                    raise PitrError(f"part {n} of the log is damaged at byte {place}")
                out.write(piece)
                unittime.going_on()
    except (EOFError, gzip.BadGzipFile, OSError) as e:
        raise PitrError(f"part {n} of the log cannot be read: {str(e)[:120]}") from e


def lay_out(root: str, base: dict, until: float | None, vol: str) -> dict:
    """The files an engine finds in its volume when it starts: the base and each part of the log up to `until`, and Valkey's own list of them. They belong to
    whom the volume belongs: seen from the server, that is another number than the engine's own."""
    here = os.path.join(vol, LIVE)
    safefs.prepare_dir(here, {vol}, 0o700)
    file, digest = str(base["file"]), hashlib.sha256()
    if file not in ("base.rdb", "base.aof"):
        raise PitrError(f"the base backup {base['id']} names no file of its own")
    with safefs.ropen(os.path.join(root, BASE_DIR, base["id"], file), "rb") as f, safefs.fopen(f"{here}/appendonly.aof.1.{file}", "wb", {vol}) as out:
        while piece := f.read(PIECE):
            digest.update(piece)
            out.write(piece)
            unittime.going_on()
    if digest.hexdigest() != base.get("sha256"):
        raise PitrError(f"the base backup {base['id']} is not what it was when it was made")
    lines, last, k = [f"file appendonly.aof.1.{file} seq 1 type b"], None, 0
    parts = {number(n): (n, whole) for n, whole, _ in segments(root)}
    n, more = _start(base), True
    while more and n in parts:
        name, whole = parts[n]
        k, more = k + 1, name.endswith(".gz")                      # nothing follows one that has no end
        dest = f"{here}/appendonly.aof.{k}.incr.aof"
        _unpack(root, name, dest, vol)
        if until is None or whole >= until or not more or n + 1 not in parts:
            got = read(dest, until)
            os.truncate(dest, got["end"])
            last, more = got["last"] or last, more and not got["cut"]
        else:
            last = whole
        lines.append(f"file appendonly.aof.{k}.incr.aof seq {k} type i")
        n += 1
    if not k:
        raise PitrError(f"the log that follows the base backup {base['id']} is not in the archive")
    safefs.write_atomic(f"{here}/appendonly.aof.manifest", "\n".join(lines) + "\n", {vol})
    whose = os.stat(vol, follow_symlinks=False)
    for name in os.listdir(here):
        safefs.prepare_file(os.path.join(here, name), {vol}, 0o600, whose.st_uid, whose.st_gid)
    safefs.prepare_dir(here, {vol}, 0o700, whose.st_uid, whose.st_gid)
    return {"parts": k, "last": last}


def recover(S, p, svc: dict, folder: str, target: dt.datetime | None, vol: str, labels: list[str], run: list[str], timeout: int, listen: str = "",
            tail: str | None = None) -> dict:
    """The service as it was at `target`, or at the end of its log (None), in the new volume `vol`, served by the engine that `run` describes and nobody
    reaches (pitr.recover). A base that cannot be read is not the end: the one before it gives the same after a longer replay. `tail`: the volume of the
    engine that is being replaced, with what it wrote after the last minute's copy."""
    root = os.path.join(_mount(p, svc), folder)
    if tail and not folder:
        with contextlib.suppress(PitrError, p.PctlError, OSError, LookupError), _alone(root):
            copy_log(root, _data(p, tail), only_more=True)
    span = reachable(root, target) if target else (spans(root) or [None])[-1]
    if not span:
        raise PitrError("there is no finished base backup to start from")
    near, bad, c, deadline = moments.starts(root, span, target)[:3], [], run[run.index("--name") + 1], time.time() + timeout
    for base in near:
        try:
            p.run(["docker", "volume", "create", *labels, vol])
            p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "-v", f"{vol}:/d",
                   "--entrypoint", "chown", svc["image"], f"{UID}:{UID}", "/d"])
            got = lay_out(root, base, target.timestamp() if target else None, _data(p, vol))
            making.named(p, [*run, "-v", f"{vol}:/data", svc["image"], "valkey-server", "--dir", "/data", "--port", "6379", "--appendonly", "yes", "--save", "",
                            "--auto-aof-rewrite-percentage", "0", "--aof-load-truncated", "no"])
            keys = _served(p, c, deadline)
            return {"base": base["id"], "base_done": base["done"], "replayed_until": iso(moments.at(got["last"])) if got["last"] else base["done"],
                    "past_the_target": False, "keys": keys, "span": span, **({"unusable": bad} if bad else {})}
        except (PitrError, p.PctlError, OSError) as e:
            if base is near[-1] or time.time() > deadline:
                raise PitrError(str(e)) from e
            bad.append(f"the base backup {base['id']}: {str(e).strip()[-200:]}")
            making.remove(p, [c], [vol])
    raise PitrError(f"no base backup finished before {iso(target)}" if target else "there is no finished base backup to start from")


def _served(p, c: str, deadline: float) -> int:
    """How many keys it holds, once it has read all of its files; or the last thing it said."""
    while True:
        r = p.run(["docker", "exec", c, "valkey-cli", "DBSIZE"], check=False)
        if r.returncode == 0 and r.stdout.strip().isdigit():           # that is one of its sixteen databases
            return sum(int(n) for n in KEYS_RE.findall(p.run(["docker", "exec", c, "valkey-cli", "INFO", "keyspace"]).stdout))
        if time.time() > deadline or p.run(["docker", "inspect", "-f", "{{.State.Running}}", c], check=False).stdout.strip() != "true":
            log = p.run(["docker", "logs", "--tail", "5", c], check=False)
            raise PitrError(f"the engine did not start on it: {((log.stdout or '') + (log.stderr or '')).strip()[-300:]}")
        unittime.going_on()
        time.sleep(0.3)


def restore(S, p, ctx, name: str, to: str, database: str | None = None, replace: bool = False, confirm: str = "", keep: bool = False, who: str = "cli",
            timeout: int = 3 * 3600, schema_changed_ok: bool = False) -> dict:
    """The service as it was, in an engine of its own that goes away again: how many keys it held."""
    svc = S.load(ctx, name)
    if not svc or not on(svc):
        raise PitrError(f"{name}: point-in-time recovery is not on")
    target = parse_time(to)
    if target > dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=5):
        raise PitrError(f"--to {iso(target)} is in the future")
    if database is not None or replace:
        raise PitrError(f"a Valkey service holds one dataset. All of it goes back with: pctl service restore {name} --to {iso(target)} --replace --confirm {name}; single keys "
                        "are copied by hand from the engine that --keep leaves")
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
        res |= {k: v for k, v in got.items() if k not in ("span", "past_the_target", "keys")}
        res.update(seconds_to_recover=round(time.time() - t0, 1), databases={"dataset": {"keys": got["keys"]}}, ok=True)
        ctx.event("service.pitr_restored", service=name, target=res["target"], base=res["base"], database=None, replace=False, by=who)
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


def resume(S, p, ctx, name: str | None = None, discard: bool = False) -> list[dict]:
    """Nothing here is done in steps that a cut could leave half done."""
    return []


def drop(S, p, ctx, name: str, copy: str, confirm: str, who: str = "cli") -> dict:
    raise PitrError(f"{copy} is not a database a restore made in {name}: a Valkey service holds one dataset")
