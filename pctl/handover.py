"""A planned move to the standby, on the server that is left (`pctl standby hand-over`; docs/standby.md, "A planned move").

A takeover after a crash works with what arrived last: up to two minutes of a database's writes, a quarter of an hour of files, and
last night's backup of a database nobody followed. When the old server is alive, none of that has to be lost. It stops writing
first, in order, and sends what is left while nothing writes any more:

  1  everything is copied while the apps serve, so that the second copy is short, also what a takeover after a crash does not
     have: the data of MariaDB, Supabase and PostgreSQL without point-in-time recovery, and the volumes that no backup takes
  2  jobs that run come to their end; nothing new begins (the fence is written down first: fencing.hold)
  3  the apps stop, then the stores, each with the time it needs. PostgreSQL closes its log and archives the last of it
  4  the fence is confirmed: Docker says that nothing runs
  5  everything is copied again, and all of it has to arrive
  6  the heartbeat carries the word of it (handnote.py): how far each database was, and which volumes came for this move

Up to there anything that fails brings this server back: it starts what it stopped, and the other one never heard of it. After the word
it stays stopped, whatever the other server answers: that one may have begun. `--undo` takes the word back, and starts this server again
only when two heartbeats without the word were taken one after the other. The first of them has then arrived before the other server could
have closed its door for a takeover, and a takeover looks once more, after it has closed the door, whether the word still stands (standby.promote)."""
from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import subprocess
import time
from pathlib import Path

import fencing
import handnote
import pitr
import services
import standby
import svcrecord
from words import plural

WORD, BACK = "HAND-OVER", "TAKE-BACK"
JOBS_WAIT = 600                 # a job that runs gets this long to end while the apps still serve
ASK_EVERY = 2.0
WHY = "it hands over to its standby (pctl standby hand-over)"


def _home(ctx) -> Path:
    return Path(f"{ctx.state}-standby")


def _keep(p, ctx, rec: dict) -> None:
    home = _home(ctx)
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    p.write_atomic(home / handnote.RECORD, json.dumps(rec, indent=1), mode=0o600)


# ------------------------------------------------------------------------------------------ what travels for a move alone
def _is_there(p, volume: str) -> bool:
    r = p.run(["docker", "volume", "inspect", volume], check=False, timeout=60)
    if r.returncode != 0 and "no such volume" not in (r.stderr or "").lower():
        raise standby.StandbyError(f"Docker does not say whether the volume {volume} is here")
    return r.returncode == 0


def _spec(p, ctx, app: str, env: str) -> dict:
    return p.stored_spec(ctx, app, env, (ctx.active(app, env) or {}).get("release", "-")) or {}


def only_now(p, ctx, taken: set[str]) -> dict[str, str]:
    """{volume: whose it is} of what no copy for a crash takes (`taken`: those it does): the data of the databases that nothing follows,
    whose files are whole only while they are stopped, and the volumes of apps that are in no backup."""
    out: dict[str, str] = {}
    for svc in services.all_services(ctx):
        if svc["kind"] == "postgres" and pitr.on(svc):
            continue
        names = [svc.get("volume"), pitr.volume(svc["name"])]
        if svc["kind"] == "supabase":
            import supabase
            names = [*supabase.volumes(svc).values(), *names]
        out |= {v: svc["name"] for v in names if v}
    for app, env in p.all_active(ctx):
        out |= {p.vol_name(app, env, v): f"{app}/{env}" for v in (_spec(p, ctx, app, env).get("compose") or {}).get("volumes") or {}}
    return {v: whose for v, whose in out.items() if v not in taken and _is_there(p, v)}


def _volumes(p, ctx) -> dict[str, dict]:
    """{volume: {"of", "src", "labels"}}"""
    taken = {s["name"].removeprefix("volumes/") for s in standby.streams(p, ctx) if s["name"].startswith("volumes/")}
    out = {}
    for v, whose in only_now(p, ctx, taken).items():
        info = json.loads(p.run(["docker", "volume", "inspect", v]).stdout)[0]
        out[v] = {"of": whose, "src": info["Mountpoint"], "labels": info.get("Labels") or {}}
    return out


def _streams(vols: dict[str, dict]) -> list[dict]:
    return [{"name": f"{handnote.FOLDER}/volumes/{v}", "src": x["src"], "every": standby.BULK_EVERY, "delete": True, "once": True} for v, x in vols.items()]


def _jobs(p) -> list[str]:
    r = p.run(["docker", "ps", "--filter", "label=paas.job", "--format", "{{.Names}}"], check=False, timeout=60)
    if r.returncode != 0:
        raise standby.StandbyError("Docker does not say what runs here")
    return r.stdout.split()


# ------------------------------------------------------------------------------------------ the plan
def plan(p, ctx) -> dict:
    """What a hand-over would do now, and what is in its way."""
    import svcrestore
    conf, blockers = standby.load_conf(ctx), []
    rec, fence = handnote.record(_home(ctx)), fencing.fenced(ctx)
    if not conf:
        blockers.append("no standby is paired: pctl standby pair HOST (docs/standby.md)")
    if fence and (not rec or fence.get("cause") not in ("hand-over", "took-over")):       # a word of an earlier move is no word for what was written since
        blockers.append(f"this server is fenced ({fence.get('why')}): nothing runs here that could be handed over")
    blockers += [f"{s['name']}: a restore of it is not finished (pctl service show {s['name']})" for s in services.all_services(ctx) if svcrestore.unfinished(ctx, s["name"])]
    # what cannot be read cannot be handed over whole, and nobody would miss it before the old server is gone
    blockers += [f"{n}: its record cannot be used ({why[:160]}): pctl service check" for n, why in svcrecord.unusable(services, ctx).items()]
    blockers += [f"{a}/{e}: what its release needs cannot be read (pctl releases {a} {e})" for a, e in p.all_active(ctx) if not _spec(p, ctx, a, e)]
    rows = {k: v for k, v in (p.read_json(ctx.state / "standby" / "ship.json", {}) or {}).items() if k != "heartbeat"}
    if conf and not rows:
        blockers.append("nothing was ever copied to the standby: pctl standby ship --force")
    vols = _volumes(p, ctx) if conf else {}
    follow = [s["name"] for s in services.all_services(ctx) if s["kind"] == "postgres" and pitr.on(s)]
    apps, jobs = [f"{a}/{e}" for a, e in p.all_active(ctx)], _jobs(p)
    return {"host": (conf or {}).get("host"), "state": (rec or {}).get("state"), "blockers": blockers, "apps": apps, "databases": follow,
            "jobs": jobs, "volumes": {v: x["of"] for v, x in vols.items()},
            "steps": ["copy everything while the apps serve" + (f", and {plural(len(vols), 'volume')} that a takeover after a crash does not have" if vols else ""),
                      *([f"wait for {plural(len(jobs), 'job')} that run{'s' if len(jobs) == 1 else ''} now ({', '.join(jobs[:3])})"] if jobs else []),
                      f"stop {plural(len(apps), 'app environment')} and then the stores: from here on nobody is served",
                      "copy what was written since, and check that all of it arrived",
                      f"tell {(conf or {}).get('host') or 'the standby'}, which takes over from then on",
                      "stay stopped (pctl standby hand-over --undo: back again, for as long as that server has not taken over)"]}


# ------------------------------------------------------------------------------------------ stopping
def _stop(p, names: list[str], grace: int | None = None) -> None:
    if names:
        p.run(["docker", "stop", *(["-t", str(grace)] if grace is not None else []), *names], check=False, timeout=(grace or 600) + 60)


def _running(p, label: str) -> list[str]:
    r = p.run(["docker", "ps", "--filter", f"label={label}", "--format", "{{.Names}}"], check=False, timeout=60)
    if r.returncode != 0:
        raise standby.StandbyError("Docker does not say what runs here")
    return r.stdout.split()


def _jobs_end(p, force: bool, limit: float = JOBS_WAIT) -> None:
    """A job that writes is not cut off in the middle: it ends, or a person says that it may be stopped."""
    end = time.monotonic() + limit
    while left := _jobs(p):
        if force:
            return
        if time.monotonic() >= end:
            raise standby.StandbyError(f"{', '.join(left[:4])} still run{'s' if len(left) == 1 else ''} after {round(limit / 60)} minutes. Wait for it, or stop it "
                                       "with the rest: --force")
        time.sleep(2)


def _stop_all(p, ctx) -> None:
    """The apps by the time each asks for, then what serves a store to others, then the stores."""
    _stop(p, _running(p, "paas.app"))
    svcs = services.all_services(ctx)
    for svc in svcs:
        if svc["kind"] == "supabase":
            import supabase
            supabase.stop_components(p, svc)
    here = set(_running(p, "paas.stateful"))
    _stop(p, sorted(here), 120)
    rec = fencing.enforce(p, ctx, WHY, "hand-over")                 # what is left is killed, and Docker is asked what runs
    if rec["state"] != "confirmed":
        raise standby.StandbyError("not everything here is seen to have stopped: " + (rec.get("error") or f"{', '.join(i[:12] for i in rec.get('running') or [])} still run"))


CONTROL = {"state": r"Database cluster state:\s*(.+)", "system": r"Database system identifier:\s*(\d+)", "checkpoint": r"Latest checkpoint location:\s*(\S+)",
           "timeline": r"Latest checkpoint's TimeLineID:\s*(\d+)", "segment": r"Bytes per WAL segment:\s*(\d+)"}


def closed_at(p, svc: dict) -> dict:
    """How far a stopped engine wrote, from its own control file: {"until", "system", "timeline"}. A clean stop of PostgreSQL ends its last
    segment, archives it, and writes its last checkpoint at the beginning of the next one: all that was committed lies before that segment."""
    r = p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--user", f"{standby.PG_UID}:{standby.PG_UID}", "--read-only", "--cap-drop", "ALL",
               "-e", "LC_ALL=C", "-v", f"{svc['volume']}:/d:ro", "--entrypoint", "pg_controldata", svc["image"], "-D", "/d"], check=False, timeout=120)
    got = {k: m[1].strip() for k, rx in CONTROL.items() if (m := re.search(rx, r.stdout or ""))}
    at, size = handnote.position(got.get("checkpoint")), int(got.get("segment") or 0)
    if r.returncode != 0 or at is None or not size or not got.get("system"):
        raise standby.StandbyError(f"{svc['name']}: how far it wrote cannot be read: {(r.stderr or r.stdout or '').strip()[-200:]}")
    if got.get("state") != "shut down":
        raise standby.StandbyError(f"{svc['name']}: it did not stop cleanly (it says: {got.get('state')}), so the last of its log is not in the archive")
    at -= at % size
    if left := not_archived(standby._mountpoint(p, svc["volume"])):
        raise standby.StandbyError(f"{svc['name']}: {plural(len(left), 'segment')} of its log did not get into its archive ({left[0]}): pctl service pitr {svc['name']}")
    return {"until": f"{at >> 32:X}/{at & 0xffffffff:X}", "system": got["system"], "timeline": int(got.get("timeline") or 0)}


def not_archived(data: str) -> list[str]:
    try:
        return sorted(n.removesuffix(".ready") for n in os.listdir(os.path.join(data, "pg_wal", "archive_status")) if n.endswith(".ready"))
    except FileNotFoundError:
        return []


# ------------------------------------------------------------------------------------------ the hand-over
def _copied(r: dict, now: str = "") -> None:
    if r.get("took_over"):
        raise standby.StandbyError("the standby answers that it took over already (pctl standby status)")
    if r["failed"] or not r.get("heartbeat"):
        raise standby.StandbyError(f"not everything arrived there: {', '.join(r['failed']) or 'the heartbeat'} (pctl standby status says why){now}")


def run(p, ctx, confirm: str, force: bool = False, wait: float = 900, say=lambda _: None) -> dict:
    """The locks are taken here, each for its own part: hours of a first copy hold up no deploy."""
    if confirm != WORD:
        raise standby.StandbyError(f"this server's apps and databases would stop, for the standby to take over. Type {WORD} to confirm (--confirm {WORD})")
    todo = plan(p, ctx)
    if todo["blockers"]:
        raise standby.StandbyError("; ".join(todo["blockers"]))
    was = handnote.record(_home(ctx)) or {}
    if was.get("word") and (fencing.fenced(ctx) or {}).get("state") == "confirmed":
        rec = {**was, "state": "handed"}                            # it stands ready since then: nothing has run here meanwhile
        _keep(p, ctx, rec)
        return _told(p, ctx, rec, wait, say)
    say(f"copying everything to {todo['host']} while the apps serve")
    with p.locked(ctx, "standby-ship"):
        _copied(standby.ship(p, ctx, force=True, also=_streams(_volumes(p, ctx))), ". Nothing was stopped here")
    with _nothing_else(p, ctx):
        rec = _handed(p, ctx, force, say)
    return _told(p, ctx, rec, wait, say)


@contextlib.contextmanager
def _nothing_else(p, ctx):
    """The platform's lock, the copies' and the backup's, for the part in which nobody is served."""
    with contextlib.ExitStack() as held:
        held.enter_context(p.locked(ctx))
        held.enter_context(p.locked(ctx, "standby-ship"))
        try:
            held.enter_context(p.locked(ctx, "backup", blocking=False))
        except BlockingIOError:
            raise standby.StandbyError("a backup is running here: hand over once it has ended (pctl backup status)") from None
        yield


def _handed(p, ctx, force: bool, say) -> dict:
    rec = {"id": secrets.token_hex(8), "state": "stopping", "at": p.iso(), "by": getattr(ctx, "actor", None) or "cli"}
    _keep(p, ctx, rec)
    t0 = time.time()
    ctx.event("standby.handing_over", id=rec["id"])
    try:
        fencing.hold(p, ctx, WHY)
        with standby.beating(lambda: standby.beat(p, ctx)):         # the standby is not to take these minutes for a loss
            _jobs_end(p, force)
            say("stopping the apps, then the stores: from here on nobody is served")
            rec["stopped"] = p.iso()
            _stop_all(p, ctx)
        rec["seconds"] = {"stop": round(time.time() - t0, 1)}
        dbs = {s["name"]: closed_at(p, s) for s in services.all_services(ctx) if s["kind"] == "postgres" and pitr.on(s)}
        say("copying what was written since")
        t1, vols = time.time(), _volumes(p, ctx)
        _copied(standby.ship(p, ctx, force=True, also=_streams(vols)))
        rec["seconds"]["copy"] = round(time.time() - t1, 1)
        rec["word"] = {"id": rec["id"], "at": p.iso(), "databases": dbs, "volumes": {v: x["labels"] for v, x in vols.items()},
                       "tunnel": bool((fencing.fenced(ctx) or {}).get("tunnel"))}
        rec["state"] = "handed"
        _keep(p, ctx, rec)                      # from here on the word may be out: nothing below may start this server again
    except BaseException as e:
        if rec["state"] == "handed":
            raise
        why = str(e)[:300] or type(e).__name__
        ctx.event("standby.hand_over_failed", id=rec["id"], why=why)
        if (fencing.fenced(ctx) or {}).get("cause") == "took-over":     # somebody there did not wait for the word
            (_home(ctx) / handnote.RECORD).unlink(missing_ok=True)
            raise standby.StandbyError("the standby took over before everything was copied, as after a crash: what was written here last is not there. This server stays "
                                       "stopped (docs/standby.md, \"After a takeover\", says how to look for it)") from e
        say("it did not work: this server starts again what it stopped")
        got = _starts(p, ctx)
        if not isinstance(e, Exception):
            raise
        raise standby.StandbyError(f"nothing was handed over: {why}. This server serves again{got}") from e
    ctx.event("standby.handed_over", id=rec["id"], databases=len(dbs), volumes=len(vols), seconds=rec["seconds"])
    return rec


def _told(p, ctx, rec: dict, wait: float, say) -> dict:
    """The word, until it is taken, and then until the other server says that it took over."""
    host, end, told = (standby.load_conf(ctx) or {}).get("host"), time.monotonic() + max(wait, 60), False
    while True:
        with p.locked(ctx, "standby-ship"):
            r = standby.beat(p, ctx, timeout=30)
        if (handnote.record(_home(ctx)) or {}).get("state") != "handed" and not r.get("took_over"):
            return {"handed_over": None, "told": told, "taken": False, "seconds": rec.get("seconds"), "note": "it was taken back meanwhile (pctl standby hand-over --undo)"}
        if r.get("took_over"):
            return {"handed_over": rec["word"], "told": True, "taken": True, "seconds": rec.get("seconds"),
                    "note": f"{host} took over. This server stays stopped, for good: its data is the older copy from now on"}
        if r.get("heartbeat") and not told:
            told = True
            say(f"{host} has everything and was told. There: sudo pctl standby promote --confirm PROMOTE")
        if time.monotonic() >= end or told and wait <= 0:
            break
        time.sleep(ASK_EVERY)
    return {"handed_over": rec["word"], "told": told, "taken": False, "seconds": rec.get("seconds"),
            "note": (f"{host} has everything, and was told. There: sudo pctl standby promote --confirm PROMOTE. " if told else
                     f"everything was copied, but {host} does not answer now, and whether it got the word is not known. ")
            + f"This server serves nobody meanwhile. To go back instead: sudo pctl standby hand-over --undo --confirm {BACK}"}


# ------------------------------------------------------------------------------------------ going back
def undo(p, ctx, confirm: str, gone: bool = False) -> dict:
    """Under the platform's lock and the copies'. `gone`: a person knows that the other server is off for good and did not take over."""
    rec = handnote.record(_home(ctx))
    if rec is None:
        raise standby.StandbyError("nothing was handed over here")
    if confirm != BACK:
        raise standby.StandbyError(f"this server would start its apps and databases again, and the standby follow it as before. Type {BACK} to confirm (--confirm {BACK})")
    if rec["state"] != "stopping":              # cut off before the word: the other server never had it
        _keep(p, ctx, {**rec, "state": "back"})
    first = standby.beat(p, ctx, timeout=60)
    again = standby.beat(p, ctx, timeout=60) if first.get("heartbeat") else first
    if first.get("took_over") or again.get("took_over"):
        raise standby.StandbyError("the standby answers that it took over: it serves now, and this server's data is the older copy. It stays stopped "
                                   "(docs/standby.md, \"After a takeover\")")
    if rec["state"] != "stopping" and not again.get("heartbeat") and not gone:
        raise standby.StandbyError("the standby does not answer, and it may take over with what it was told: this server stays stopped. Try again once it "
                                   "answers. When it is off for good and did not take over: --standby-is-gone")
    if gone and not again.get("heartbeat"):
        fencing.no_lease(p, ctx)                # it would stop this server again within the minute
    ctx.event("standby.hand_over_undone", id=rec.get("id"), standby="answers" if again.get("heartbeat") else "gone" if gone else "never told")
    return {"undone": True, "note": f"this server serves again{_starts(p, ctx)}"}


def _starts(p, ctx) -> str:
    """The fence goes, everything starts, and the other server drops what came for the move alone. What did not work, in words."""
    left = fencing.lift(p, ctx)
    (_home(ctx) / handnote.RECORD).unlink(missing_ok=True)
    try:
        booted = p.boot(ctx)
        bad = list(booted.get("failed") or [])
    except (p.PctlError, OSError, subprocess.SubprocessError) as e:
        bad = [str(e)[:200]]
    _forget(p, ctx)
    if left:
        bad.append(f"{plural(len(left), 'container')} did not get the restart policy back: docker update --restart unless-stopped {' '.join(i[:12] for i in left)}")
    return "" if not bad else f", but not all of it: {'; '.join(bad)[:400]} (pctl status)"


def _forget(p, ctx) -> None:
    """The copies of this move, off the other server's disk: they get older from now on, and nothing would use them."""
    empty = _home(ctx) / "nothing"
    empty.mkdir(mode=0o700, exist_ok=True)
    try:
        standby.send(p, ctx, {"name": handnote.FOLDER, "src": str(empty), "delete": True})
    except (p.PctlError, standby.StandbyError, OSError, subprocess.SubprocessError) as e:
        p.log("warn", "the copies of the hand-over stay on the standby until the next one", error=str(e)[:200])
