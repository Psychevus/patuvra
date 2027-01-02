"""`pctl service restore NAME`: a managed service put back from its backup, on a machine that has its record and its
sealed passwords but not its data.

Until 0.25 only the drill knew how: a lost host's PostgreSQL had to be put back by hand, with the platform's initdb
options, access rules, roles and snapshot tags worked out from its source. The restore is the drill's own code
(services.load_pg, services.load_valkey, supabase.drill), pointed at the service's new volume:

    restore(S, p, ctx, NAME)               the last complete backup
    restore(S, p, ctx, NAME, frm=...)      an earlier one: its time (2026-12-21, 2026-12-21T03:15) or a snapshot's id
    restore(S, p, ctx, NAME, to="latest")  no backup: what its archive holds, to the end (pitr.recover) or to a moment. Where the archive
                                           has more than the last backup and nothing was said, the restore asks which of the two
    restore(S, p, ctx, NAME, replace=True) in the place of what the service holds now, damaged or not: that is kept beside it
    restore(S, p, ctx, NAME, kept=True)    no backup: what a service held before such a restore, or one that was deleted without
                                           --purge, on the volume it kept
    (one that was deleted with --purge is put back from its backup as any other)
    unfinished(ctx, NAME)                  a restore of this service that was cut off

What it never does is write over data: it stops when the service's volume exists, or moves what is in it into a volume of its
own when it is told to (formerdata.py), and moves it back when the restore fails. The engine it fills has no network,
so no app reads a half-restored database; what was restored is compared with what the backup recorded about itself, and
only then does the service start under its own address. A difference stops it and removes what it made;
`--accept-differences` keeps the result, with the differences named.

A restore that is cut off leaves a note in root's ledger directory. The note is what allows the next try to remove the
half-filled volume, and what keeps `service start` and the boot from starting an engine on it. Once the data is whole the
note says so and stays until the rest is done (the apps' release commands are marked, the service runs, its archive has a
base): the same command does what is missing and touches the data no more. It is not in the state tree, where the console
broker could write one for a volume that is whole. The watchdog does not wait for that command (settle): it does the rest of one
whose data is whole, and brings back what the service held before one that is not. Only where the service held nothing before does it
stay down, for a person to say what comes in its place.

An app's release commands (migrations) that ran after the backup was taken are not in the restored data:
jobs.data_restored marks them, and the next deploy of such a release asks instead of skipping them."""
from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import re
import subprocess
import time
from pathlib import Path

import fetching
import formerdata
import lostdata
import making
import resticcmd
import safefs

READY_S = 120


def note_path(ctx, name: str) -> Path:
    import jobs
    return jobs.mirror_dir(ctx) / f"restoring-{name}.json"


def unfinished(ctx, name: str) -> dict | None:
    try:
        rec = safefs.load_json(note_path(ctx, name))
    except (FileNotFoundError, PermissionError):    # as in making.unfinished
        return None
    except (OSError, ValueError):
        return {"unreadable": True}
    return rec if isinstance(rec, dict) else {"unreadable": True}


def pick(S, ctx, name: str, frm: str | None) -> dict:
    """The backup to restore: the last complete one, or the newest whose time or whose snapshot `frm` begins. While a whole server is put back
    from an export, the export's own dump: no record of this server names it, and none will (its next drill would look for it in the backups)."""
    here = (getattr(ctx, "dumps_here", None) or {}).get(name)
    if here and (not frm or frm == "latest" or str(here["ts"]).startswith(frm)):
        return here
    mans = S.backup_manifests(ctx, name)
    if not mans:
        raise S.ServiceError(f"{name}: no record of a complete backup in {S.state_dir(ctx) / name / 'backups.jsonl'}. On a new "
                             "machine the platform's files come first: pctl recovery restore (docs/runbooks/disaster-recovery.md)")
    if not frm or frm == "latest":
        return mans[0]
    if len(frm) >= 8:
        for m in mans:
            if str(m.get("ts") or "").startswith(frm) or any(i.startswith(frm) for i in snapshot_ids(m)):
                return m
    raise S.ServiceError(f"{name}: no complete backup from {frm!r}. The records go back to {mans[-1].get('ts')}; the newest: " +
                         ", ".join(str(m.get("ts")) for m in mans[:5]))


def snapshot_ids(man: dict) -> list[str]:
    """Every snapshot one backup of a service consists of."""
    out = [man.get("roles_snapshot")]
    for it in man.get("items") or []:
        out += [it.get("snapshot"), *((it.get(k) or {}).get("snapshot") for k in ("files", "functions")), *(x.get("snapshot") for x in (it.get("parts") or {}).values())]
    return sorted({x for x in out if x})


def data_from(man: dict) -> str:
    """The moment whose data a backup holds: when its first dump began (before 0.26 only the end was recorded)."""
    at = [it["at"] for it in man.get("items") or [] if it.get("at")]
    if at:
        return min(at)
    end = dt.datetime.fromisoformat(str(man["ts"]).replace("Z", "+00:00"))
    return (end - dt.timedelta(seconds=float(man.get("seconds") or 0))).strftime("%Y-%m-%dT%H:%M:%SZ")


def restore(S, p, ctx, name: str, frm: str | None = None, kept: bool = False, accept_differences: bool = False,
            who: str = "cli", replace: bool = False, confirm: str = "", to: str | None = None) -> dict:
    if kept:
        return _go_back(S, p, ctx, svc, confirm, who) if (svc := S.load(ctx, name)) else _take_back(S, p, ctx, name, who)
    if frm and to:
        raise S.ServiceError("--from is one of the backups, --to a moment in the archive: one of the two")
    svc = S.load(ctx, name)
    if not svc and (gone := _without_data(S, p, ctx, name)):
        svc = _named_again(S, p, ctx, name, gone)
        try:
            return restore(S, p, ctx, name, frm, False, accept_differences, who, to=to)
        except BaseException:
            if unfinished(ctx, name) is None:     # nothing was made: it is a deleted service as before
                _retire_again(S, p, ctx, svc, gone)
            raise
    if not svc:
        raise S.ServiceError(f"no service {name!r}" + (f": it was deleted with its volume kept (pctl service restore {name} "
                                                       "--kept)" if _retired(S, ctx, name) else
                                                       ". On a new machine the platform's files come first: pctl recovery "
                                                       "restore (docs/runbooks/disaster-recovery.md)"))
    half = unfinished(ctx, name) or {}
    if half.get("unreadable"):                    # it says whether the volume may go: not to be guessed
        if not replace:
            raise S.ServiceError(f"{name}: a restore was cut off, and its note {note_path(ctx, name)} cannot be read, so nobody knows whether the volume "
                                 f"{svc['volume']} is whole. To start over, and keep what is in it beside: pctl service restore {name} --replace --confirm {name}")
        half = {}
    if half.get("whole"):
        last = "" if to or not (replace or frm) else next((str(m.get("ts")) for m in S.backup_manifests(ctx, name)), "")
        asked = frm if frm and frm != "latest" else last or ("" if to == "latest" else to or "")
        if not str(half.get("data_from") if to else half.get("backup")).startswith(asked):
            raise S.ServiceError(f"{name}: the data of {_of(half)} is back and the rest is not done: first pctl service restore {name}. To go "
                                 "elsewhere then" + (f", as to its last backup ({last})" if last else "") + f": the same with --replace --confirm {name}")
        res = _end(S, p, ctx, svc, half, time.time(), who)
        return {**res, "to_know": [f"this was the rest of the restore of {half.get('ts')}, which had been cut off: its data was back already, and "
                                   "what was written since is still there", *res.get("to_know", [])]}
    if half.get("from"):
        return _swap(S, p, ctx, svc, half, who)
    if not half and not replace and not lost(p, svc):       # the data is there: what is gone beside it comes back, and no more
        import planeparts
        import supabase as _sb
        if missing := planeparts.gone(_sb, p, ctx, svc):
            return planeparts.restore(S, _sb, resticcmd.put_tree, p, ctx, svc, missing, accept_differences, who)
        if svc["kind"] == "supabase" and p.container_running(svc["container"]) and (files := planeparts.files_gone(_sb, p, svc)):
            return planeparts.files_back(S, _sb, p, ctx, svc, files, who)
    lostdata.not_on_another_disk(p, ctx, f"the data of {name}")
    if to := to or (None if frm else half.get("to")):
        man, way = None, _in_archive(S, p, svc, to)
    else:
        man = pick(S, ctx, name, frm)
        way = {"backup": man.get("ts"), "data_from": data_from(man)}
    vols = data_volumes(svc)
    there = [v for v in vols if p.run(["docker", "volume", "inspect", v], check=False).returncode == 0]
    over = svc["volume"] in there and not half and not lost(p, svc)
    further = None if to or frm or half else _further(S, p, svc, way["data_from"])
    if further or over and (not replace or confirm != name):
        raise S.ServiceError(_which(S, p, ctx, svc, way, to, further, over, replace))
    if over and (why := formerdata.no_room(p, there)):
        raise S.ServiceError(f"{name}: {why}: there is no room for both. Make room (pctl doctor says what takes it), or give up what is there "
                             f"now: docker rm -f {svc['container']} && docker volume rm {' '.join(there)} && pctl service restore {name}")
    admin = _secret(S, p, ctx, name)
    t0, tag = time.time(), f"paas-restore-{name}"
    env, moved = S.stored_in(p, ctx, man) if man else {}, own_subnet(S, p, ctx, svc)
    _image(S, p, ctx, svc)
    held = _held(S, p, ctx, svc, over)
    note = {"ts": p.iso(), "by": who, **way, **{k: half[k] for k in ("aside", "set_aside") if k in half}, **({"aside": formerdata.names(p, there)} if over else {})}
    write_note(p, ctx, name, note)
    try:
        _parts_down(p, svc)
        if note.get("aside") and not note.get("set_aside"):
            _set_aside(p, ctx, svc, note)
        try:
            _remove(p, svc, tag, vols)            # of a restore that was cut off; nothing else can be there (above)
        except making.Stays as e:
            raise S.ServiceError(f"{name}: what a restore that was cut off left cannot be taken away: {e}") from e
        if to:
            checks = _from_archive(S, p, ctx, svc, note, tag)
        else:
            for v in vols:
                p.run(["docker", "volume", "create", *S.volume_labels(svc), v])
            checks = {"postgres": _postgres, "mariadb": _mariadb, "valkey": _valkey, "s3": _s3, "supabase": _supabase}[svc["kind"]](S, p, ctx, svc, man, tag, env, admin)
        if later := sorted(held - {c.get("database") for c in checks}):
            checks.append({"check": "databases", "not_in_it": later, "ok": True})
        # what this release measures in another way than the one that made the backup is no difference: it is said, no more
        bad = [c for c in checks if not c.get("ok") and not c.get("unproven")]
        if bad and not accept_differences:
            raise S.ServiceError(f"{name}: what was restored is not " + ("whole" if to else "what the backup recorded") + ", so it was removed again and "
                                 f"nothing was started: {_say(bad)}. Try " + ("an earlier moment (--to), a backup (--from latest)" if to else
                                 "an earlier backup (--from)") + ", or keep the result with --accept-differences")
    except BaseException as e:
        with contextlib.suppress(making.Stays):   # the note stays with it: the same command starts over
            _undo(S, p, ctx, svc, tag, vols, note)
        ctx.event("service.restore_failed", service=name, backup=note["backup"], by=who)
        if note.get("aside") and isinstance(e, (S.ServiceError, p.PctlError)) and unfinished(ctx, name) is None:
            raise S.ServiceError(f"{e}. What {name} held before is back in its place") from e
        raise
    finally:
        with contextlib.suppress(making.Stays):
            making.remove(p, [tag, f"{tag}-init"], [f"{tag}-restore"])
    cur = S.load(ctx, name) or svc
    cur.update({k: svc[k] for k in ("subnet", "ip", "image", "version", "public") if k in svc})
    return _whole(S, p, ctx, svc, cur, note | {"checks": checks, "moved": moved, "differences": bool(bad)}, t0, who,
                  {"differences": _say(bad)} if bad else {})


def _whole(S, p, ctx, svc: dict, cur: dict, note: dict, t0: float, who: str, more: dict, wait: bool = True) -> dict:
    cur["restored"] = {"ts": p.iso(), "backup": note["backup"], "by": who, **more}
    S.save(p, ctx, cur)
    making.settle(p)
    note = {**note, "whole": True}
    write_note(p, ctx, svc["name"], note)
    return _end(S, p, ctx, svc, note, t0, who, wait)


def _held(S, p, ctx, svc: dict, there: bool) -> set[str]:
    """The databases there were, as far as anybody can say. One that a person made by hand stands in none of the platform's records, and
    `postgres` is in no backup of a release up to 0.25: a restore that did not bring them back said nothing of them."""
    if svc["kind"] not in S.DATABASES:
        return set()
    out = set(svc.get("databases") or {})
    with contextlib.suppress(S.ServiceError, LookupError, TypeError, AttributeError):
        out |= {str(i["database"]) for i in S.backup_manifests(ctx, svc["name"])[0]["items"]}
    # a sick engine is not asked: it may never answer
    if there and p.run(["docker", "inspect", "-f", "{{.State.Health.Status}}", svc["container"]], check=False).stdout.strip() == "healthy":
        with contextlib.suppress(p.PctlError, OSError, ValueError, subprocess.TimeoutExpired):
            out |= set(S.databases_of(p, svc)[0])
    return out


def write_note(p, ctx, name: str, note: dict) -> None:
    import jobs
    jobs.make_ledger(ctx)
    p.write_atomic(note_path(ctx, name), json.dumps(note))


def _parts_down(p, svc: dict) -> None:
    """What stands in front of a data plane's engine stops until the data is back; the start at the end brings it up again. Where the
    engine was lost it used to run on: its data API then met a database that did not know its password yet, which it takes for a reason
    to end, and it ended seconds after the restore had been called done (R14-360)."""
    if svc["kind"] == "supabase":
        import supabase
        supabase.stop_components(p, svc)


def _set_aside(p, ctx, svc: dict, note: dict) -> None:
    """The service stops, a healthy engine cleanly, so that what is kept is whole; then its data moves, and the note says so."""
    p.run(["docker", "stop", "-t", "120", svc["container"]], check=False, timeout=180)
    making.remove(p, [svc["container"]], [])
    formerdata.set_aside(p, svc, note["aside"], note["ts"])
    note["set_aside"] = True
    write_note(p, ctx, svc["name"], note)


def _undo(S, p, ctx, svc: dict, tag: str, vols: list[str], note: dict) -> None:
    """A restore that did not come to its end leaves what was there before it: nothing, or what the service held."""
    if note.get("set_aside") or not note.get("aside"):       # else its volume holds what has not been moved yet
        _remove(p, svc, tag, vols)
    if note.get("set_aside"):                                # and from here on what has been moved back: not to be removed again
        write_note(p, ctx, svc["name"], {**note, "set_aside": False})
    formerdata.put_back(p, note.get("aside") or {}, S.volume_labels(svc))
    note_path(ctx, svc["name"]).unlink(missing_ok=True)
    if note.get("aside"):
        try:
            S.start(p, ctx, svc["name"], wait=30)
        except Exception as e:  # noqa: BLE001 - it runs as before, or as badly as before: the restore's own error is raised, and this log and the doctor say the rest
            p.log("warn", "the service did not come up after a restore was undone", service=svc["name"], error=p.redact(str(e))[:200])


def _of(note: dict) -> str:
    return str(note.get("backup")) if note.get("to") or note.get("from") else f"its backup of {note.get('backup')}"


def _which(S, p, ctx, svc: dict, way: dict, to: str | None, further: str | None, over: bool, asked: bool) -> str:
    """What a restore would bring back and what it would not, before it does anything: over data, or where the archive has more than the
    backup. Up to 0.26 last night's backup came back without a word of the day that the archive had."""
    name, users = svc["name"], S.bound_apps(ctx, svc["name"], p)
    do, sure = f"pctl service restore {name}", f" --replace --confirm {name}" if over else ""
    ways = [(way["backup"], f"--to {to}")] if to else [(f"its backup of {way['backup']}, without what was written after {way['data_from']}", "--from latest" if further else "")]
    if further:
        ways.insert(0, (f"the end of its archive, with every write until {further}", "--to latest"))
    out = [f"{name}: its volume {svc['volume']} exists, and a restore never writes over data by itself." if over and not asked else f"{name}: {'one of two ways' if further else 'what it would do'}."]
    out += [f"  to {what}:\n    {' '.join(f'{do} {how}'.split())}{sure}" for what, how in ways]
    if over and (done := svc.get("restored") or {}).get("ts", "") > p.iso(p.now() - 86400):       # the watchdog ended it, and the command is given again
        out.append(f"What it holds now is {_of(done | {'to': not str(done.get('backup'))[:1].isdigit()})}, put back at {done['ts']}, and what was written since.")
    if over:
        out.append(f"What {name} holds now is kept in a volume of its own, and --kept puts it back." + (f" {', '.join(users)} cannot reach it meanwhile." if users else ""))
    return "\n".join([*out, "--from TIME names an earlier backup" + (", --to TIME another moment" if further or to else "")])


# ----------------------------------------------------------------------------------------------- from its archive
def _further(S, p, svc: dict, than: str) -> str | None:
    """Until when its archive goes, where that is later than what its last backup holds."""
    import moments
    archive = S.archive_of(svc)
    with contextlib.suppress(p.PctlError, moments.PitrError, OSError, ValueError, LookupError):
        end = archive.spans(moments.mount(p, svc))[-1]["to"] if archive and archive.on(svc) else ""
        return end if end > than else None
    return None


def _in_archive(S, p, svc: dict, to: str) -> dict:
    """What `--to` brings back, for the restore's note; the reason when it cannot."""
    import moments
    name, archive = svc["name"], S.archive_of(svc)
    if not archive or not archive.on(svc):
        raise S.ServiceError(f"{name}: point-in-time recovery is not on, so it has no archive: --from names one of its backups")
    try:
        root = moments.mount(p, svc)
        if to == "latest":
            if not (sp := archive.spans(root)):
                raise moments.PitrError("its archive has no finished base backup to start from" + (
                    f"; the one from before its last restore has: --to {old[-1]['to']}" if (old := archive.window(root).get("before")) else ""))
            return {"to": to, "backup": f"the end of its archive ({sp[-1]['to']})", "data_from": sp[-1]["to"]}
        target = moments.parse_time(to)
        if not (folder := moments.archive_at(root, target)):
            archive._archive_up_to(S, p, svc, root, target)
        archive.reachable(os.path.join(root, folder), target)
    except (moments.PitrError, p.PctlError) as e:
        hint = ". --to latest brings back what there is" if "the archive ends at" in str(e) else ""
        raise S.ServiceError(f"{name}: {e}{hint}") from e
    return {"to": moments.iso(target), "backup": f"{moments.iso(target)}, from its archive", "data_from": moments.iso(target)}


def _from_archive(S, p, ctx, svc: dict, note: dict, tag: str) -> list[dict]:
    """The engine itself as its archive has it, with every database, role and setting of that moment. "latest": to the last write
    that can be read, also of what the damaged engine had not archived yet. Every row is read then, which every page's
    checksum has to pass, and each app's own login is tried."""
    import moments
    cat, vol, archive = S.CATALOG[svc["kind"]], svc["volume"], S.archive_of(svc)
    target = None if note["to"] == "latest" else moments.parse_time(note["to"])
    root = moments.mount(p, svc)
    try:
        got = archive.recover(S, p, svc, moments.archive_at(root, target) if target else "", target, vol, S.volume_labels(svc),
                           _isolated(p, svc, cat, tag), 6 * 3600, "127.0.0.1", (note.get("aside") or {}).get(vol))
    except (moments.PitrError, p.PctlError) as e:
        raise S.ServiceError(f"{svc['name']}: its archive could not be replayed: {e}. Its last backup: --from latest") from e
    until = got["replayed_until"]
    if not target:
        end = max(until or "", got["span"]["to"])
        note.update(backup=f"the end of its archive ({end})", data_from=end)
    note["replayed"] = {k: got[k] for k in ("base", "replayed_until", "unusable", "left_out") if got.get(k)}
    eng, checks = {"container": tag, "kind": svc["kind"]}, []
    if whole := svc["kind"] == "valkey":        # one dataset, all of it read; its users are in no log: they are the sealed ones
        _users(S, p, ctx, svc, S._open(p, ctx, S.secret_dir(ctx) / svc["name"] / "admin.age").strip())
        checks = [{"database": "dataset", "proof": "read", "keys_restored": got["keys"], "ok": True}]
    for db in [] if whole else S.databases_open(p, eng):
        try:
            rows = S.table_counts(p, eng, db)
            app = S._app_access(p, ctx, svc, tag, db, "127.0.0.1")
            checks.append({"database": db, "proof": "read", "tables": len(rows), "rows_restored": sum(rows.values()), **({"app": app} if app else {}),
                           "ok": not app or app["ok"]})
        except Exception as e:  # noqa: BLE001 - one that cannot be read does not hide what the others hold
            checks.append({"database": db, "error": f"{type(e).__name__}: {p.redact(str(e))[:300]}", "ok": False})
    p.run(["docker", "stop", "-t", "300", tag], timeout=360)
    return checks


# ----------------------------------------------------------------------------------------------- what it held before
def _go_back(S, p, ctx, svc: dict, confirm: str, who: str) -> dict:
    """What a restore put aside comes back, and what the service holds now takes its place: a restore that was the wrong
    answer costs nothing. One that was cut off is taken back in the same way."""
    name, note = svc["name"], unfinished(ctx, svc["name"]) or {}
    if note.get("from") or note.get("whole"):
        raise S.ServiceError(f"{name}: a restore was cut off and has to come to its end first: pctl service restore {name}")
    cut, old = bool(note.get("aside")), formerdata.kept(p, name)
    if not cut and not old:
        raise S.ServiceError(f"service {name!r} exists, and nothing from before a restore is kept; if it does not run: pctl service start {name}")
    if confirm != name:
        raise S.ServiceError(f"{name} goes back to what it held until {note['ts'] if cut else old[0]['ts']}. " + (
            "The half of the backup that was restored is removed" if cut else "What it holds now is kept in its place") +
            f". To do it: pctl service restore {name} --kept --confirm {name}")
    if cut:
        _undo(S, p, ctx, svc, f"paas-restore-{name}", data_volumes(svc), note)
        ctx.event("service.restored", service=name, kept_volume=svc["volume"], by=who)
        return {"service": name, "volume": svc["volume"], "ok": True, "next": f"pctl service show {name}"}
    return _swap(S, p, ctx, svc, {"ts": p.iso(), "backup": f"what it held until {old[0]['ts']}", "by": who, "data_from": old[0]["ts"],
                                  "from": old[0]["volumes"], "aside": formerdata.names(p, list(old[0]["volumes"]))}, who)


def settle(S, p, ctx, svc: dict, note: dict) -> str:
    """The end of a restore whose process is gone, for the watchdog (svcrevive.restores). Up to 0.26's own tests one that was killed or lost its
    power left the service down until somebody came back and typed the command again."""
    cut = f"its restore of {note.get('ts')} was cut off"
    if note.get("whole"):
        _end(S, p, ctx, svc, note, time.time(), "watchdog", wait=False)
        return f"{cut} once its data was back: the rest is done, it holds {_of(note)}"
    if note.get("from"):
        _swap(S, p, ctx, svc, note, "watchdog", wait=False)
        return f"{cut} on the way back: it holds {_of(note)}"
    _undo(S, p, ctx, svc, f"paas-restore-{svc['name']}", data_volumes(svc), note)
    ctx.event("service.restore_undone", service=svc["name"], backup=note.get("backup"), by=note.get("by"), detail=f"it was to bring back {_of(note)}")
    return f"{cut}: it holds what it held before"


def _swap(S, p, ctx, svc: dict, note: dict, who: str, wait: bool = True) -> dict:
    name, t0 = svc["name"], time.time()
    write_note(p, ctx, name, note)
    _parts_down(p, svc)
    if not note.get("set_aside"):
        _set_aside(p, ctx, svc, note)
    formerdata.put_back(p, note["from"], S.volume_labels(svc))
    return _whole(S, p, ctx, svc, S.load(ctx, name) or svc, note, t0, who, {}, wait)


def _end(S, p, ctx, svc: dict, note: dict, t0: float, who: str, wait: bool = True) -> dict:
    """What follows once the data is whole, by the same run or by the next one after it was cut off. First what an app's next
    deploy decides by: up to 0.26's own tests a restore killed here left migrations counted as done that the data did not
    have, and could not be run again, because the volume exists. `wait`: for the new base backup, which takes hours for a large database."""
    import jobs
    name, moved, ok = svc["name"], note.get("moved"), not note.get("differences")
    marked = jobs.data_restored(p, ctx, svc, note["data_from"], who)
    if "archive" not in note:                     # not before the data is whole: --to reads the one that is put aside here
        note = {**note, "archive": _new_archive(S, p, svc)}
        write_note(p, ctx, name, note)
    archive = note["archive"]
    S.start(p, ctx, name, wait=180 if wait else 90)
    if archive:
        import moments
        try:                                      # the old archive belongs to the engine that is gone
            archive = {**archive, **({"base": S.archive_of(svc).base_backup(S, p, ctx, name)["id"]} if wait else {"base_unit": moments.base_by_itself(p, name)})}
        except Exception as e:  # noqa: BLE001 - the data is back; the nightly run takes the base, the doctor says it is missing
            archive = {**archive, "base_error": p.redact(str(e))[:200]}
    other = _on_another(S, p, ctx, name)
    res = {"service": name, "backup": note.get("backup"), "ok": ok, "seconds": round(time.time() - t0, 1), "checks": note.get("checks") or [],
           "release_commands": marked, **({"to": note["to"], **note.get("replayed", {})} if note.get("to") else {}),
           **({"address": {"now": svc["ip"], "was": moved}} if moved else {}), **({"archive": archive} if archive else {})}
    ctx.event("service.restored", service=name, backup=note.get("backup"), ok=ok, seconds=res["seconds"], by=who)
    note_path(ctx, name).unlink(missing_ok=True)
    if said := _to_know(res["checks"]) + [f"{x}. It was left out, and nothing is missing for it" for x in res.get("unusable") or []] + \
            [f"not brought back, look whether it is needed: {x}" for x in res.get("left_out") or []] + \
            [migrate_again(x, any(m.get("release") == x["release"] for m in marked)) for x in other]:
        res["to_know"] = said
    res["next"] = _next(S, p, ctx, svc, moved)
    if note.get("aside"):
        res["kept"] = sorted(note["aside"].values())
        res["next"] += (f". What {name} held before is kept; to put it back: pctl service restore {name} --kept. Once nobody needs it: docker volume rm "
                        + " ".join(res["kept"]))
    return res


def _on_another(S, p, ctx, name: str) -> list[dict]:
    """Which releases serve on another schema than their own now. Kept with the service, for the doctor (attention.older_schema)."""
    import datastate
    other = datastate.on_another(p, ctx, name)
    if other and (cur := S.load(ctx, name)):
        cur["restored"] = {**(cur.get("restored") or {}), "another_schema": [{k: x[k] for k in ("app", "env", "release")} for x in other]}
        S.save(p, ctx, cur)
    return other


def migrate_again(x: dict, command: bool) -> str:
    key = f"{x['app']} {x['env']}"
    return (f"{x['app']}/{x['env']} runs {x['release'][:12]}, which went live on another schema than the one that is back ({'; '.join(x['changes'][:2])}): "
            "what was migrated since is not in it. " + (f"Its release command makes that again: pctl release-step rerun {key}" if command else
            f"An app that migrates when it starts makes that again: pctl restart {key}. Or go back to a release that ran on it: "
            f"pctl rollback {key} --dry-run says which"))


def _to_know(checks: list[dict]) -> list[str]:
    """What the restore could not bring back or could not prove, although nothing it compared was different."""
    out = []
    for c in checks:
        if c.get("unproven"):
            out.append(f"{c['database']}: every row is the backup's, but its {', '.join(c['not_comparable_sections'])} could not be compared: {c['note']}")
        if c.get("rounded"):
            out.append(f"{c['database']}: MariaDB's own dump writes a FLOAT with six digits, so what these columns had beyond them is not in a backup: "
                       f"{', '.join(c['rounded'][:5])}. An archive (pctl service pitr) has them as they were, and so has a DOUBLE")
        if c.get("not_in_it"):
            out.append(f"these databases are not in it, they are younger or a preview's: {', '.join(c['not_in_it'])}. An app's next deploy makes its own, empty" +
                       (". A backup of a release up to 0.25 has no `postgres`, whatever was in it" if "postgres" in c["not_in_it"] else ""))
        if c.get("not_in_backup"):
            out.append(f"this backup was {c['not_in_backup']}")
        if c.get("functions_missing"):
            out.append(f"the code of these functions is not in the backup: {', '.join(c['functions_missing'])}. Deploy them again (pctl service functions)")
    return out


def cut_off(ctx, name: str) -> str | None:
    """What the doctor says of a restore that did not end."""
    rec = unfinished(ctx, name)
    if rec is None:
        return None
    return ("its restore was cut off after the data was whole: what an app's next deploy has to run again is not marked yet, or "
            "its archive has no base" if rec.get("whole") else
            "its restore was cut off: its volume holds half of its data, and nothing starts it" +
            (f". What it held before is kept; to go back to it: pctl service restore {name} --kept" if rec.get("aside") else ""))


# ----------------------------------------------------------------------------------------------- what a restore needs
def data_volumes(svc: dict) -> list[str]:
    """The volumes a restore fills. What the nightly files hold (a plane's functions, its Storage files) is put back
    with them (pctl recovery restore), and is made here when it is not there."""
    if svc["kind"] == "supabase":
        import supabase as _sb
        v = _sb.volumes(svc)
        return [v["data"], v["config"]]
    return [svc["volume"]]


def lost(p, svc: dict) -> str | None:
    """Why there is nothing to start: the volume of its data is gone, or has nothing in it. None: it has, or nobody can say."""
    r = p.run(["docker", "volume", "inspect", "-f", "{{.Mountpoint}}", svc["volume"]], check=False)
    if r.returncode != 0:
        return f"its data volume {svc['volume']} is not there" if "no such volume" in (r.stderr or "").lower() else None
    with contextlib.suppress(OSError):
        if not os.listdir(r.stdout.strip()):
            return f"its data volume {svc['volume']} is empty"
    return None


def _remove(p, svc: dict, tag: str, vols: list[str]) -> None:
    making.remove(p, [tag, f"{tag}-init", svc["container"]], [*vols, f"{tag}-restore"])


def _secret(S, p, ctx, name: str) -> str:
    f = S.secret_dir(ctx) / name / "admin.age"
    if not f.exists():
        raise S.ServiceError(f"{name}: its sealed password {f} is missing: it is in the files' backup (/etc/paas), restore those first")
    try:
        return S._open(p, ctx, f).strip()
    except Exception as e:
        raise S.ServiceError(f"{name}: its password cannot be opened with {ctx.p['age_identity']}: this is another machine's "
                             "key. Install host.agekey from the recovery kit there") from e


def own_subnet(S, p, ctx, svc: dict) -> str | None:
    """The service keeps its address, unless another network of this machine has it: then it gets a free one, and the
    watchdog starts its apps again, which read it at their start. Returns the address it had, when it changed."""
    if p.run(["docker", "network", "inspect", svc["network"]], check=False).returncode == 0:
        return None
    used, was = S.used_subnets(p), None
    if svc["subnet"] in used:
        was = svc["ip"]
        svc["subnet"] = S.pick_subnet(used | S.taken_subnets(p, ctx, but=svc["name"]))
        svc["ip"] = svc["subnet"].replace(".0/24", ".10")
        ctx.event("service.moved", service=svc["name"], was=was, now=svc["ip"])
        p.log("warn", "another network has the addresses of this service: it got new ones", service=svc["name"], was=was, now=svc["ip"],
              **({"next": _next(S, p, ctx, svc, was)} if S.bound_apps(ctx, svc["name"], p) else {}))
    pub = svc.get("public") if isinstance(svc.get("public"), dict) else None
    if pub and pub.get("subnet") in used | {svc["subnet"]}:
        svc["public"] = {**pub, "subnet": S.pick_subnet(used | S.taken_subnets(p, ctx, but=svc["name"]) | {svc["subnet"]})}
    if was:
        import stale
        stale.ask(p, ctx, svc["name"], "the address")
    if was or pub:
        cur = S.load(ctx, svc["name"])
        cur.update({k: svc[k] for k in ("subnet", "ip", "public") if k in svc})
        S.save(p, ctx, cur)
    return was


def _image(S, p, ctx, svc: dict) -> None:
    """The engine image the service ran, by digest; the catalog's of the same major version when no registry has it."""
    if fetching.is_here(p, svc["image"]) or p.run(["docker", "pull", "-q", svc["image"]], check=False, timeout=900).returncode == 0:
        return
    cat = S.CATALOG[svc["kind"]]
    if cat["major"] != svc.get("major") or svc["image"] == cat["image"]:
        raise S.ServiceError(f"{svc['name']}: its engine image {svc['image'].split('@')[0]} cannot be pulled")
    fetching.need(p, cat["image"])
    svc["image"], svc["version"] = cat["image"], cat["version"]


# ----------------------------------------------------------------------------------------------- one for every engine
def _isolated(p, svc: dict, cat: dict, tag: str) -> list[str]:
    """The restore's engine: the service's own limits, no network, and gone after a reboot (a cut-off restore is
    started again, not resumed)."""
    mem = str(p.parse_size(svc["memory"]))
    return ["docker", "run", "-d", "--name", tag, "--network", "none", "--user", f"{cat['uid']}:{cat['uid']}", "--read-only",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--memory", mem, "--memory-swap", mem,
            "--pids-limit", "256", "--stop-timeout", "300", "--label", "paas.platform=true", "--label", "paas.restore=true",
            "--tmpfs", "/tmp"]


def _ready(S, p, tag: str, cmd: list[str]) -> None:
    end = time.time() + READY_S
    while p.run(["docker", "exec", tag, *cmd], check=False).returncode != 0:
        if time.time() > end:
            log = p.run(["docker", "logs", "--tail", "5", tag], check=False)
            raise S.ServiceError(f"the restore's engine did not start: {((log.stdout or '') + (log.stderr or ''))[-300:]}")
        time.sleep(0.5)


def _postgres(S, p, ctx, svc: dict, man: dict, tag: str, env: dict, admin: str) -> list[dict]:
    cat = S.CATALOG["postgres"]
    S.init_data(p, svc, admin)
    # the loopback asks an app's role for its password (PG_HBA), as the service will; only the restore reaches it
    settings = {**S.pg_settings(S.mb(p, svc["memory"]), svc.get("planner")), "listen_addresses": "127.0.0.1", "archive_mode": "off"}
    making.named(p, [*_isolated(p, svc, cat, tag), "-v", f"{svc['volume']}:{cat['data']}", "--tmpfs",
                    f"/var/run/postgresql:uid={cat['uid']},gid={cat['uid']},mode=0700", "--shm-size", "64m", svc["image"], "postgres",
                    *[x for k, v in settings.items() for x in ("-c", f"{k}={v}")]])
    _ready(S, p, tag, ["pg_isready", "-q", "-U", "postgres", "-h", "/var/run/postgresql"])
    checks = S.load_pg(p, ctx, svc, man, tag, env, host="127.0.0.1")
    p.run(["docker", "stop", "-t", "300", tag], timeout=360)          # a clean shutdown: its checkpoint is on disk
    return checks


def _mariadb(S, p, ctx, svc: dict, man: dict, tag: str, env: dict, admin: str) -> list[dict]:
    import mariadb
    cat = S.CATALOG["mariadb"]
    S.init_data(p, svc, admin)
    making.named(p, mariadb.isolated(svc, _isolated(p, svc, cat, tag), svc["volume"], cat["uid"], S.mb(p, svc["memory"])))
    mariadb.ready(p, tag)
    checks = mariadb.load(S, p, ctx, svc, man, tag, env)
    p.run(["docker", "stop", "-t", "300", tag], timeout=360)
    return checks


def _users(S, p, ctx, svc: dict, admin: str) -> None:
    roles = {f.stem: S._open(p, ctx, f).strip() for f in (S.secret_dir(ctx) / svc["name"] / "roles").glob("*.age")}
    S.init_data(p, svc, admin, acl=S.valkey_acl({**roles, "paas-admin": admin}))


def _valkey(S, p, ctx, svc: dict, man: dict, tag: str, env: dict, admin: str) -> list[dict]:
    _users(S, p, ctx, svc, admin)
    chk = S.load_valkey(p, svc, man, svc["volume"], tag, env)
    cli = ["docker", "exec", tag, "valkey-cli"]
    # the service runs with an append-only file and reads nothing else at its start: it is written from the dataset now
    p.run([*cli, "CONFIG", "SET", "appendonly", "yes"])
    end = time.time() + 1800
    while True:
        info = p.run([*cli, "INFO", "persistence"]).stdout
        if "aof_rewrite_in_progress:0" in info and "aof_rewrite_scheduled:0" in info:
            break
        if time.time() > end:
            raise S.ServiceError("the append-only file was not written within 30 minutes")
        time.sleep(0.5)
    if "aof_last_bgrewrite_status:ok" not in info:
        raise S.ServiceError("the append-only file could not be written (disk full?)")
    p.run(["docker", "stop", "-t", "300", tag], timeout=360)
    return [chk]


def _s3(S, p, ctx, svc: dict, man: dict, tag: str, env: dict, admin: str) -> list[dict]:
    import objectstore
    cat, it = S.CATALOG["s3"], man["items"][0]
    objectstore.put_back(p, env, svc, it, svc["volume"], cat["uid"])
    return [objectstore.prove(S, p, ctx, svc, it, svc["volume"], tag, _isolated(p, svc, cat, tag))]


def _supabase(S, p, ctx, svc: dict, man: dict, tag: str, env: dict, admin: str) -> list[dict]:
    import planeparts
    import supabase as _sb
    v, comps = _sb.volumes(svc), svc.get("components") or []
    item = man["items"][0]
    for comp in ("tls", "storage", "functions"):
        if comp not in comps or p.run(["docker", "volume", "inspect", v[comp]], check=False).returncode == 0:
            continue
        planeparts.volume(S, _sb, p, svc, comp, v[comp])
    chk = _sb.drill(S, p, ctx, svc, item, tag, env, vols={"data": v["data"], "config": v["config"]}, admin=admin)
    _sb.set_role_passwords(S, p, ctx, svc, tag)   # before anybody can reach this engine: from its first moment on it knows its own parts
    p.run(["docker", "stop", "-t", "300", tag], check=False, timeout=360)
    _sb.seal_root_key(S, p, ctx, svc)
    files = item.get("files") or {}
    if "storage" in comps and files.get("snapshot"):
        # the files' own snapshot belongs to these rows; restic writes back owner, mode and Storage's attributes
        resticcmd.put_tree(p, env, files["snapshot"], files["path"], str(_sb.storage_root(p, svc)))
    if gone := _sb.bundles_missing(_sb.functions_root(p, svc), deployed) if (deployed := _sb.bundles_of(svc)) else []:
        if (item.get("functions") or {}).get("snapshot"):
            _sb.functions_back(p, env, item, _sb.functions_root(p, svc))
            gone = _sb.bundles_missing(_sb.functions_root(p, svc), deployed)
        if gone:                                  # the data is what this command answers for: the rest is said
            chk["functions_missing"] = gone
    return [chk]


def _new_archive(S, p, svc: dict) -> dict | None:
    """Point-in-time recovery starts anew: the restored engine is another cluster, whose segments have the names of the
    old one's. An archive that came back with the files is moved aside inside its volume, not deleted."""
    archive = S.archive_of(svc)
    if not archive or not archive.on(svc):
        return None
    vol = archive.init_volume(S, p, svc["name"], svc["image"])
    old = archive.set_aside(S, p, svc)
    return {"volume": vol, **({"old_kept_as": old} if old else {})}


def _say(bad: list[dict]) -> str:
    out = []
    for c in bad:
        what = c.get("database") or c.get("check") or "the backup"
        why = [c["error"]] if c.get("error") else [k.replace("_", " ") + ": " + ", ".join(map(str, c[k][:3])) for k in (
            "missing_tables", "different_tables", "unexpected_tables", "different_schema_sections", "sequences_behind",
            "missing_roles", "different_roles", "missing", "not_made") if c.get(k)]
        if c.get("check") == "dump integrity" or c.get("bytes_identical") is False:
            why.append("the stored dump's bytes are not the ones that were written")
        if (c.get("app") or {}).get("ok") is False:
            why.append(f"its app's login or grants: {json.dumps(c['app'])[:200]}")
        if not why and "keys_expected" in c:
            why.append(f"{c.get('keys_restored')} keys, the backup had {c['keys_expected']}")
        out.append(f"{what} ({'; '.join(why) or 'differs'})")
    return "; ".join(out)[:900]


def _next(S, p, ctx, svc: dict, moved: str | None) -> str:
    users = S.bound_apps(ctx, svc["name"], p)
    if not users:
        return "nothing is bound to it here: pctl reconcile deploys what the desired state holds"
    import stale
    if moved or (why := (stale.asked(ctx).get(svc["name"]) or {}).get("why")):       # another address, or another private CA
        return (f"{'the address' if moved else why} of {svc['name']} is a new one, and its apps read that when they start: the watchdog starts those that run "
                "again within a minute (or now: pctl restart APP ENV): " + ", ".join(users))
    return "its apps reach it again under the same address: " + ", ".join(users)


# ----------------------------------------------------------------------------------------------------- a kept volume
def _retired(S, ctx, name: str) -> list[Path]:
    pat = re.compile(rf"\.retired-{re.escape(name)}-([0-9]+)")
    got = [(int(m.group(1)), d) for d in S.state_dir(ctx).glob(f".retired-{name}-*") if (m := pat.fullmatch(d.name))]
    return [d for _, d in sorted(got, reverse=True)]


def _without_data(S, p, ctx, name: str) -> Path | None:
    """The newest record of a deleted service whose data went with it: only a backup brings that one back."""
    for d in _retired(S, ctx, name)[:1]:
        svc = S._read(d / "service.json", name)
        r = p.run(["docker", "volume", "inspect", svc["volume"]], check=False)
        if svc.get("purging") or r.returncode != 0 and "no such volume" in (r.stderr or "").lower():
            return d
    return None


def _named_again(S, p, ctx, name: str, gone: Path) -> dict:
    """The record of a service that was deleted with its data gets its name back, and so do its sealed credentials: up to 0.26 a
    purge removed those, although it had asked for a backup first, and that backup could not be put back by any command."""
    here, kept = S.secret_dir(ctx) / name, S.secret_dir(ctx) / gone.name
    if kept.is_dir():
        if here.exists():
            raise S.ServiceError(f"{here} is in the way: the credentials of the deleted {name} are in {kept}. Look at whose the first are, "
                                 "and move them away")
        kept.rename(here)
    gone.rename(S.state_dir(ctx) / name)
    svc = S._read(S.state_dir(ctx) / name / "service.json", name)
    svc.pop("purging", None)                      # or the next --purge would ask for no backup
    S.save(p, ctx, svc)
    return svc


def _retire_again(S, p, ctx, svc: dict, gone: Path) -> None:
    import svcrecord
    name = svc["name"]
    S.save(p, ctx, {**svc, "purging": p.iso()})
    if (S.secret_dir(ctx) / name).is_dir():
        (S.secret_dir(ctx) / name).rename(S.secret_dir(ctx) / gone.name)
    (S.state_dir(ctx) / name).rename(gone)
    svcrecord.forget(ctx, name)


def _take_back(S, p, ctx, name: str, who: str) -> dict:
    """A service deleted without --purge, on the volume it kept: its newest retired record gets its name back."""
    old = _retired(S, ctx, name)
    if not old:
        raise S.ServiceError(f"no service {name!r} was deleted here")
    svc = S._read(old[0] / "service.json", name)
    if p.run(["docker", "volume", "inspect", svc["volume"]], check=False).returncode != 0:
        raise S.ServiceError(f"{name}: its volume {svc['volume']} is gone. Its last backup: pctl service restore {name}")
    _secret(S, p, ctx, name)
    budget, need, used = p.parse_size(ctx.p["memory_budget"]), p.parse_size(svc["memory"]), p.committed_memory(ctx)
    if used + need > budget:
        raise S.ServiceError(f"{name} needs {p.fmt_bytes(need)}; {p.fmt_bytes(max(0, budget - used))} of the memory budget is free")
    old[0].rename(S.state_dir(ctx) / name)
    moved = own_subnet(S, p, ctx, svc)
    S.start(p, ctx, name, wait=180)
    ctx.event("service.restored", service=name, kept_volume=svc["volume"], by=who)
    return {"service": name, "volume": svc["volume"], "ok": True, "next": _next(S, p, ctx, svc, moved)}
