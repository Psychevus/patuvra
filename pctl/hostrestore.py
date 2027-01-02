"""`pctl recovery restore`: a whole server put back on a new machine, from the recovery kit and the backups alone (DR-03,
DR-05).

    plan(p, ctx, ...)      what would be restored, from which recovery point, and what will be missing. Changes nothing
    restore(p, ctx, ...)   does it. Cut off, or stopped by something that can be fixed: run it again, it goes on

The machine has the platform installed and nothing deployed. The order: the kit's keys, the configuration, the platform's
state and the ledger of the release commands, the volumes (a SQLite file from its consistent copy), the images built on
the old server, the databases (`pctl service restore`, which compares each with what its backup recorded), then the
boot that starts every app at the release it had.

What was here before (this machine's own keys, configuration and state) is moved into /var/lib/paas-recovery, not deleted.
Timers and Bridge are off meanwhile, and every command that changes something waits for this one or refuses while it is
unfinished: a reconcile that saw half of the state would remove apps.

Numbers differ between machines: the ids Docker gives the containers (userns-remap), and those of the platform's own
users. The recovery point says what they were, and what is restored gets this machine's."""
from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import re
import shutil
import time
import tomllib
from pathlib import Path

import clock
import gittrust
import lostdata
import making
import resticcmd
import safefs
import succession

VOL_RE = re.compile(r"/volumes/([A-Za-z0-9][A-Za-z0-9_.-]*)/_data")
SAME_NIGHT = dt.timedelta(hours=6)
WENT_BACK = dt.timedelta(hours=36)
STEPS_SHOWN = 12


# what backups and kits made before 0.26 do not hold: said before such a restore, and again after it (_next)
BEFORE = ("images: those versions saved none. What was built or imported on the old server has to be built again",
          "what was switched on; and a kit of such a version has neither the accounts of Bridge nor the deploy keys of private repositories, nor the "
          "key that signs desired state")
BEFORE_DOC = 'docs/runbooks/disaster-recovery.md, "Backups made before 0.26"'


class NotEmpty(Exception):
    pass


def work_dir(ctx) -> Path:
    return Path(f"{ctx.state}-recovery")          # beside the state tree, which is moved aside and put back


def journal(ctx) -> dict | None:
    try:
        j = safefs.load_json(work_dir(ctx) / "restore.json")
        return j if isinstance(j, dict) else {"status": "running", "unreadable": True}
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return {"status": "running", "unreadable": True}


def unfinished(ctx) -> Path:
    """Here while a restore is not whole: pctl.locked refuses then, so nothing is changed before all of it is back. A file
    of its own, without contents: the journal is root's alone, and Bridge's broker has to see it too."""
    return work_dir(ctx) / "unfinished"


def let_service(ctx, name: str) -> bool:
    """`pctl service restore NAME` while the restore of the whole server waits for exactly that: a service whose newest
    dump did not come back is restored from another one by hand, and the rest goes on after it. From where the whole restore
    reads: with --repository the settings that are back name the old server's place, which this machine may not have."""
    j = journal(ctx)
    if not j or j.get("status") != "running" or name not in (j.get("services_failed") or {}):
        return False
    ctx.restoring = True
    if j.get("repository"):
        ctx.repository, ctx.dumps_here = j["repository"], (j.get("point") or {}).get("dumps_here")
    return True


def service_done(p, ctx, name: str) -> None:
    j = journal(ctx)
    if j and f"service {name}" not in j["done"]:
        j["done"].append(f"service {name}")
        j["services_failed"].pop(name, None)
        p.write_atomic(work_dir(ctx) / "restore.json", json.dumps(j, indent=1), mode=0o600)


# ------------------------------------------------------------------------------------------------------- what to restore
def months(p, ctx) -> list[dict]:
    """The environments of the repositories to look in: this one, or the last months' when each month has its own."""
    env = p.backup_env(ctx)
    if env.get("RESTIC_EPOCH") != "monthly" or not env.get("RESTIC_REPOSITORY_BASE"):
        return [env]
    out, day = [], dt.datetime.now(dt.timezone.utc).replace(day=1)
    for _ in range(6):
        out.append({**env, "RESTIC_REPOSITORY": p.backup_repository(env, day)})
        day = (day - dt.timedelta(days=1)).replace(day=1)
    return out


def find(p, ctx, want: str | None) -> tuple[dict, dict]:
    """(recovery point, restic's environment): the newest complete one, or the one `want` begins (an id or a time). Files that were saved more
    than a day after the last point of all are of a server that went back to a version without recovery points: they are what is newest."""
    import recovery
    partial, why = None, ""

    def asked(pt: dict) -> bool:
        return any(str(x).startswith(want or "-") for x in (pt["id"], pt["ts"], f"snapshot-{(pt.get('files') or {}).get('snapshot')}"))

    def later(files: dict, pt: dict) -> bool:
        return dt.datetime.fromisoformat(files["ts"]) > dt.datetime.fromisoformat(pt["ts"]) + WENT_BACK
    for env in months(p, ctx):
        if p.run(["restic", "cat", "config", "--no-lock"], env=env, check=False, timeout=300).returncode != 0:
            why = f"{env.get('RESTIC_REPOSITORY')} cannot be opened"
            continue
        last, whole, own = None, None, set()
        for pt in recovery.stored(p, ctx, env):
            last = last or pt
            own.add((pt.get("files") or {}).get("snapshot"))
            if asked(pt):
                return pt, env
            if not want and pt.get("status") == "complete":
                whole = pt
                break
            partial = partial or pt
        if old := _before_points(p, ctx, env, own, asked if want else None):
            if want or not (last or partial):
                return old, env
            if last and later(old, last):
                return {**old, "last_point": {k: (whole or last)[k] for k in ("id", "ts")}}, env
        if whole or partial and env["RESTIC_REPOSITORY"].startswith(resticcmd.EXPORT):          # an export has one, and the plan says what it lacks
            return whole or partial, env
    if want:
        raise p.PctlError(f"no recovery point {want!r} in the backups: pctl recovery list --stored")
    if partial:
        raise p.PctlError(f"no recovery point is complete. The newest is {partial['id']}, without: "
                          + ", ".join(str(m.get("part")) for m in partial.get("missing") or [])[:300],
                          hint=f"pctl recovery restore {partial['id']}   restores what it has")
    raise p.PctlError("no backup of this platform found" + (f": {why}" if why else ""), hint="check RESTIC_* in backup.env")


def _before_points(p, ctx, env: dict, own: set, asked=None) -> dict | None:
    """Backups made before 0.26 have no recovery points: a files' snapshot that is in no point (`own`: those of the points) stands for one, the
    newest or the one that is `asked` for. `dumps`: each service's last backup in the repository. Those versions saved the files first, so
    what they say of the dumps ends with the night before."""
    r = p.run(["restic", "snapshots", "--json", "--no-lock"], env=env, timeout=300)
    snaps = clock.newest_first(json.loads(r.stdout or "[]"), lambda s: s.get("time"))
    for s in snaps:
        if "paas" in (s.get("tags") or []) and s["id"] not in own:
            pt = {"v": 0, "id": f"snapshot-{s['id'][:8]}", "ts": clock.utc(s["time"]), "version": "before 0.26", "status": "complete",
                  "missing": [], "releases": {}, "services": {}, "files": {"snapshot": s["id"], "paths": s.get("paths") or []},
                  "images": {}, "remap_base": "missing", "ids": {}}
            if asked is None or asked(pt):
                return pt | {"dumps": _last_dumps(snaps, pt["ts"])}
    return None


def _last_dumps(snaps: list[dict], files: str) -> dict[str, dict]:
    """What the tags of a service's snapshots (the newest first) tell of its backups. `latest`: when its last dump was made. `backup`: the last
    whole run of the night in which the `files` were saved, as a record without what a release writes down of its dumps. A run of an engine
    begins with its roles, and a Valkey store is one dump. The parts of a Supabase plane belong together, and that is told by its record only."""
    latest: dict[str, str] = {}
    found: dict[str, dict] = {}
    runs: dict[str, dict] = {}
    until = dt.datetime.fromisoformat(files) + SAME_NIGHT
    for x in snaps:
        tags, at, what = x.get("tags") or [], clock.utc(x["time"]), str((x.get("paths") or [""])[0]).rsplit("/", 1)[-1]
        name, db = (next((t[len(k):] for t in tags if t.startswith(k)), "") for k in ("svc:", "db:"))
        db, plane = "dataset" if what == "dump.rdb" else db, any(t.startswith("sb") for t in tags)
        if name and (db or plane):
            latest.setdefault(name, at)
        if not name or plane or name in found:
            continue
        run = runs.setdefault(name, {"ts": at, "ok": True, "items": []})
        if db:
            run["items"].append({"database": db, "snapshot": x["id"], "at": at, "unrecorded": True})
        if what in ("roles.sql", "dump.rdb"):                  # its beginning
            del runs[name]
            if run["items"] and dt.datetime.fromisoformat(run["ts"]) < until:
                found[name] = run | ({"roles_snapshot": x["id"]} if what == "roles.sql" else {})
    return {n: {"latest": at, "backup": found.get(n)} for n, at in latest.items()}


def _last_backup(p, ctx, pt: dict, svc: dict) -> None:
    """The dumps of the night in which the files were saved become this service's last backup, which is what comes back. With what the files say
    of them it was the one of the night before: a day's writes were in the repository, and nobody was told."""
    import services
    last, had = ((pt.get("dumps") or {}).get(svc["name"]) or {}).get("backup"), next(iter(services.backup_manifests(ctx, svc["name"])), {})
    if last and last["ts"] > str(had.get("ts") or "") and _of(had) <= _of(last):       # else that run was cut off
        p.append_jsonl(services.state_dir(ctx) / svc["name"] / "backups.jsonl", last)


def _of(rec: dict) -> set:
    return {i.get("database") for i in rec.get("items") or []}


def _younger(ctx, pt: dict) -> dict[str, str]:
    """Services that are back as of another dump than the last one in the repository, with that one's time."""
    import services
    had = {n: str(((services.load(ctx, n) or {}).get("restored") or {}).get("backup") or "") for n in pt.get("dumps") or {}}
    return {n: d["latest"] for n, d in sorted((pt.get("dumps") or {}).items()) if had[n] and d["latest"] > had[n]}


def plan(p, ctx, pt: dict, env: dict) -> dict:
    age = time.time() - dt.datetime.fromisoformat(pt["ts"].replace("Z", "+00:00")).timestamp()
    svcs, old = pt.get("services") or {}, pt.get("v") == 0
    vols = [m.group(1) for x in pt["files"]["paths"] if (m := VOL_RE.search(x))]
    gone = [f"{r}: built on the old server, not in the backups; it has to be built again" for r in (pt.get("images") or {}).get("absent") or []]
    return {"point": pt["id"], "from": pt["ts"], "age_hours": round(age / 3600, 1), "status": pt["status"],
            "apps": {k: str(v.get("release") or "")[:12] for k, v in (pt.get("releases") or {}).items()},
            "databases": {k: ("stopped: its volume" if v.get("stopped") else v.get("backup") or "no backup") for k, v in svcs.items()} | {
                k: (d.get("backup") or {}).get("ts") or f"the last one its records name; there is one of {d['latest']}" for k, d in sorted((pt.get("dumps") or {}).items())},
            "volumes": vols, "images": len((pt.get("images") or {}).get("images") or []),
            "missing": [f"{m.get('part')}: {m.get('error')}" for m in pt.get("missing") or []] + gone + [*(BEFORE if old else ())]
            + ([f"the last recovery point is of {last['ts']}, before this server went back to such a version, and older than these files. It holds the "
                f"images of its time: pctl recovery restore {last['id']}"] if (last := pt.get("last_point")) else []),
            "written_after": f"what was written after this time is not in the {'export' if 'dumps_here' in pt else 'backups'}",
            "repository": p.redact(str(env.get("RESTIC_REPOSITORY")))}


def if_lost(p, ctx) -> dict:
    """`pctl recovery show`: would this server come back if it were lost now, and as what? The overview's judgement, and the
    point a restore without a name takes (the newest complete one); without one, the newest, which it has to be told."""
    import recovery
    pts = recovery.points(p, ctx)
    best = next((pt for pt in pts if pt.get("status") == "complete"), pts[0] if pts else None)
    res = plan(p, ctx, best, {}) if best else None
    if res:
        del res["repository"]                          # `backup.target` says it, without what is secret in it
    return {**recovery.overview(p, ctx), "newest": res, "later": [_line(pt) for pt in pts[:pts.index(best)]] if best else []}


def in_use(p, ctx) -> list[str]:
    """What this machine already runs or keeps: a restore is for one that has nothing."""
    out = [f"{a}/{e}" for a, e in p.all_active(ctx)]
    import services
    out += [f"service {s['name']}" for s in services.all_services(ctx)]
    for what in (["ps", "-a", "--format", "{{.Names}}"], ["volume", "ls", "--format", "{{.Name}}"]):
        for label in ("paas.app", "paas.service-name"):
            out += [f"{what[0].replace('ps', 'container')} {n}" for n in
                    p.run(["docker", *what, "--filter", f"label={label}"], check=False).stdout.split()]
    return list(dict.fromkeys(out))


# ------------------------------------------------------------------------------------------------------------ the restore
def begin(p, ctx, kit: Path | None, point: str | None, repository: str | None):
    """(ctx, recovery point, restic's environment, journal or None) of a restore, with the kit's keys in place in a
    directory of their own: nothing of this machine is changed yet."""
    j = journal(ctx)
    if j and j.get("unreadable"):
        raise p.PctlError(f"{work_dir(ctx) / 'restore.json'} cannot be read: how far the last restore got is unknown")
    if j and j.get("status") == "done":
        raise p.PctlError(f"this server was restored at {j.get('finished')} from {j.get('point', {}).get('id')}: a second "
                          f"restore needs a machine with nothing on it (or remove {work_dir(ctx)} once you are sure)")
    if j:
        kit = Path(j["kit"]) if j.get("kit") else None
        env = _env(p, ctx, kit, j.get("repository"))
        env["RESTIC_REPOSITORY"] = j["env_repository"]
        return ctx, j["point"], env, j
    busy = in_use(p, ctx)
    if busy:
        raise p.PctlError(f"this machine is not empty ({', '.join(busy[:6])}{', ...' if len(busy) > 6 else ''}): a whole server is "
                          "restored onto one that has the platform and nothing else",
                          hint="one database: pctl service restore NAME; one volume or an older file: docs/runbooks/backup-restore.md")
    if kit:
        import recoverykit
        d = work_dir(ctx) / "kit"
        shutil.rmtree(d, ignore_errors=True)
        recoverykit.unpack(p, kit, d)
        kit = d
    _env(p, ctx, kit, repository)
    if str(repository or "").startswith(resticcmd.EXPORT):
        _whole_export(p, ctx, Path(str(repository).removeprefix(resticcmd.EXPORT)), kit)
    pt, env = find(p, ctx, point)
    return ctx, pt, env, None if not kit else {"kit": str(kit)}


def _whole_export(p, ctx, top: Path, kit: Path | None) -> None:
    """Anybody who had an export in hand could change it, and it says what root puts where: nothing of one is used before all of it is what the old
    server wrote."""
    import export
    try:
        export.check(top, _identity(ctx, kit))
    except export.ExportError as e:
        raise p.PctlError(f"nothing of {top} is restored: {e}") from e


def _identity(ctx, kit: Path | None) -> Path:
    """The file of the key that opens the lost server's secrets; its name is a setting."""
    here = Path(ctx.p["age_identity"])
    if not kit:
        return here
    with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
        here = Path(tomllib.loads(safefs.read_text(kit / "etc/platform.toml"))["platform"]["age_identity"])
    return kit / "keys" / here.name


def _env(p, ctx, kit: Path | None, repository: str | None) -> dict:
    """The backups' settings as the kit has them, before (and after) they are installed here. --repository: another
    place the repository was copied to; the settings that are installed stay the old server's."""
    if kit:
        ctx.p["backup_env"] = str(kit / "etc" / "backup.env")
        ctx.restic_password = str(kit / "keys" / "restic.pass")
        ctx.export_identity = str(_identity(ctx, kit))
    if repository:
        ctx.repository = repository
    return p.backup_env(ctx)


def restore(p, ctx, kit: Path | None = None, point: str | None = None, repository: str | None = None, who: str = "cli",
            accept_differences: bool = False, start: bool = True) -> dict:
    ctx, pt, env, j = begin(p, ctx, kit, point, repository)
    ctx.restoring, ctx.dumps_here = True, pt.get("dumps_here")
    work, export = work_dir(ctx), "dumps_here" in pt
    safefs.ensure_dir(work, 0o711)                    # Bridge's broker sees `unfinished`, and nothing else in here
    resumed = bool(j and j.get("started"))
    if not resumed:
        j = {**(j or {}), "status": "running", "started": p.iso(), "by": who, "point": pt, "repository": repository,
             "env_repository": env["RESTIC_REPOSITORY"], "done": [], "own": str(work / f"before-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}")}
    said: list[str] = []
    t0 = time.time()

    def save():
        p.write_atomic(work / "restore.json", json.dumps(j, indent=1), mode=0o600)

    def step(sid: str, fn, say=None):
        if sid in j["done"]:
            return
        try:
            r = fn()
        except Exception as e:
            j["stopped"] = {"at": sid, "error": p.redact(str(e))[:500], "ts": p.iso()}
            save()
            raise p.PctlError(f"the restore stopped at {sid}: {p.redact(str(e))[:500]}",
                              hint="what was done is kept: fix the cause, then `pctl recovery restore --yes` goes on from here") from e
        making.settle(p)
        j["done"].append(sid)
        j.pop("stopped", None)
        save()
        if say:
            said.append(say(r) if callable(say) else say)

    save()
    snap = pt["files"]["snapshot"]
    r = p.run(["restic", "snapshots", snap, "--json", "--no-lock"], env=env, timeout=300)
    real = json.loads(r.stdout or "[]")
    if not real:
        raise p.PctlError(f"the files' snapshot {snap[:8]} of {pt['id']} is not in the repository")
    unfinished(ctx).touch(mode=0o644)
    held = _quiet(p, j, save)
    own = Path(j["own"])
    step("keys", lambda: _keys(p, ctx, own), "the kit's keys are installed")
    conf = p.Ctx(ctx.conf_path)                       # the kit's platform.toml from here on: its directories are the old server's
    conf.restoring, conf.event = True, ctx.event
    for k in ("repository", "restic_password", "dumps_here"):
        if hasattr(ctx, k):
            setattr(conf, k, getattr(ctx, k))
    if j.get("kit"):
        conf.p["backup_env"] = ctx.p["backup_env"]
    ctx = conf
    import recovery
    foreign = recovery.foreign_paths(p, ctx, real[0].get("paths") or [], {**pt, "adopted": True})
    if foreign:
        raise p.PctlError(f"snapshot {snap[:8]} holds paths no backup of this platform has ({', '.join(foreign[:3])}): it was not made "
                          "by it, and nothing of it is restored")
    paths = [x for x in real[0]["paths"]]
    lite = {x["path"]: x["copy"] for x in pt["files"].get("sqlite") or []}
    torn = j.setdefault("torn", {})                   # what a try before this one found counts too
    import jobs
    step("state", lambda: (_tree(p, ctx, env, snap, paths, own, pt, lite, torn), _unpaired(ctx, j), jobs.from_a_copy(p, ctx)),
         "configuration, platform state and ledger are back")
    ctx.restic_password = None                        # its own place again
    ctx.p["backup_env"] = str(p.Ctx(ctx.conf_path).p["backup_env"])
    _env(p, ctx, None, j.get("repository"))
    for path in paths:
        m = VOL_RE.search(path)
        if m:
            step(f"volume {m.group(1)}", lambda path=path, name=m.group(1): _volume(p, ctx, env, snap, path, name, pt, lite, torn),
                 f"volume {m.group(1)}")
    import sqlitecopy
    import backuprun
    sqlitecopy.discard(backuprun.sqlite_stage(ctx))
    if not export:                                    # its one point is of no use to the backups: what it names is not in them
        step("points", lambda: recovery.adopt(p, ctx, env), lambda n: f"{n} recovery point(s) the ledger did not name yet")
    if (pt.get("images") or {}).get("snapshot"):
        step("images", lambda: _images(p, ctx, env, pt["images"], pt), lambda n: f"{n} image(s) built on the old server")
    _registry(p, step, pt)
    failed = j["services_failed"] = _services(p, ctx, pt, j, save, step, accept_differences, who)
    save()
    if not failed:
        step("record", lambda: recovery.taken_from(p, ctx, None if export else pt, bool(j.get("kit"))))
    with contextlib.suppress(p.PctlError), p.locked(ctx):      # its copy here is in no backup, and says what makes an image. If not, the next pass says why
        p.sync_repo(ctx)
    pulled = succession.pull(p, ctx)
    empty = succession.missing_volumes(p, ctx)
    booted: dict = {}
    if start and not failed:
        j["status"] = "starting"                      # the state is whole: what starts the apps may run from here on
        save()
        unfinished(ctx).unlink(missing_ok=True)
        try:
            booted = p.boot(ctx)
        except Exception as e:  # noqa: BLE001 - the data is back; what does not start is said, and can be started again
            booted = {"started": [], "failed": [p.redact(str(e))[:300]]}
    whole = not failed and not booted.get("failed") and not pulled and not torn
    younger = {} if failed else _younger(ctx, pt)
    j["status"] = "running" if failed else "done"
    if not failed:
        j["finished"] = p.iso()
        unfinished(ctx).unlink(missing_ok=True)
        shutil.rmtree(work / "kit", ignore_errors=True)
    save()
    _resume(p, held if start and not failed else [])
    doors = succession.switch_on(p, pt) if start and not failed else []
    off = [] if start else sorted({*held, *succession.automation(pt)})    # what deploys, schedules and answers waits with the apps
    ctx.event("recovery.restored" if whole else "recovery.restore_incomplete", point=pt["id"], services_failed=len(failed),
              apps_failed=len(booted.get("failed") or []), by=who)
    took = round(time.time() - t0, 1)
    if whole:
        recovery.note_whole(p, ctx, True, pt["id"], took)
    return {"restored": "complete" if whole else "data" if not failed else "partly", "point": pt["id"], "from": pt["ts"],
            "ok": whole, "resumed": resumed, "seconds": took, "steps": said,
            "services_failed": failed, "images_not_pulled": pulled, "empty_volumes": empty, **({"sqlite_as_read": torn} if torn else {}),
            **({"younger_dumps": younger} if younger else {}), "started": booted.get("started") or [],
            "apps_failed": booted.get("failed") or [], "kept": str(own), "next": _next(p, ctx, failed, pulled, booted, off, doors, empty, j)}


def _next(p, ctx, failed, pulled, booted, off, doors, empty=(), j=None) -> list[str]:
    if failed:
        return ["fix what is named under services_failed, then pctl recovery restore --yes (it goes on there); an earlier dump of one "
                "service: pctl service restore NAME --from TIME; to accept what differs: --accept-differences"]
    out = []
    if pt := j["point"] if j and (j.get("point") or {}).get("v") == 0 else None:
        out.append("these backups are of a version before 0.26, which left things out: the automation, Bridge's accounts, the deploy keys of private "
                   f"repositories, the key that signs desired state. {BEFORE_DOC} has the steps")
        if late := _younger(ctx, pt):
            out.append(", ".join(f"{n} (of {ts})" for n, ts in late.items()) + ": a younger dump than the one that is back now is in the repository. "
                       "The same section says how to take it, before the apps write")
    if pulled:
        out.append("some images are not here: images_not_pulled says what each needs. Then pctl boot, which fetches them and starts these apps")
    if empty:
        out.append(f"{', '.join(empty[:4])}: no backup takes this volume, so it is new and empty here")
    if j and j.get("torn"):
        out.append(f"{', '.join(list(j['torn'])[:4])}: as it was read while its app wrote it, and may be damaged (sqlite_as_read says "
                   "why). From another backup: pctl recovery files, docs/runbooks/backup-restore.md")
    if booted.get("failed") and not pulled:
        out.append("pctl boot, then pctl doctor: what did not start says why")
    if off:
        out.append("no app was started and the automation is off. To start them: pctl boot; then systemctl enable --now " + " ".join(off))
    return [*out, "check the apps here first: pctl status, pctl doctor",
            "keep the old server off: two servers with the same apps, jobs and tunnel both answer",
            *(["then let visitors in, as they came before. " + d for d in doors] or ["then point DNS or the tunnel at this server"]),
            *([f"the old server had a standby, {j['standby']}, and this one has none: sudo pctl standby pair {j['standby']}"] if j and j.get("standby") else []),
            *(["delete kit.tgz from this server, it holds every key unencrypted; your recovery kit stays good, the keys are the same"]
              if j and j.get("kit") else [])]


# ------------------------------------------------------------------------------------------------------------- its parts
# off while the state is moved: what reads or changes it. Not the Docker guard (this command itself goes through it), the
# registry's fence and the front door
QUIET = ("paas-*.timer", "paas-*.path", "paas-console*.socket", "paas-intake.socket", "paas-routes.service")
LEFT_ON = ("paas-docker-guard.service", "paas-registry-fence.service", "paas-edge-relay.service", "paas-tunnel.service",
           "paas-ingress.service")


def _active(p, *patterns: str) -> list[str]:
    r = p.run(["systemctl", "list-units", "--state=active,activating", "--plain", "--no-legend", *patterns], check=False)
    return [ln.split()[0] for ln in (r.stdout or "").splitlines() if ln.split()]


def _quiet(p, j: dict, save) -> list[str]:
    """Timers, Bridge and the intake off; what ran is written down first, so that a second try starts it again too."""
    if "units" not in j:
        j["units"] = _active(p, *QUIET)
        save()
    if j["units"]:
        p.run(["systemctl", "stop", *j["units"]], check=False, timeout=300)
    if run := [u for u in _active(p, "paas-*.service") if u not in LEFT_ON]:
        p.run(["systemctl", "stop", *run], check=False, timeout=300)
    return j["units"]


def _resume(p, units: list[str]) -> None:
    if units:
        p.run(["systemctl", "start", *units], check=False, timeout=300)


def _keys(p, ctx, own: Path) -> None:
    kit = work_dir(ctx) / "kit"
    if not kit.is_dir():
        return
    etc = ctx.etc_dir
    keep = own / "etc"
    keep.mkdir(mode=0o700, parents=True, exist_ok=True)
    p.run(["cp", "-a", f"{etc}/.", str(keep)])
    for src in sorted(kit.rglob("*")):
        if src.is_dir():
            continue
        rel = src.relative_to(kit)
        if rel.parts[0] == "keys":
            dst = etc / rel
        elif rel.parts[0] == "etc":
            dst = etc / rel.name
        else:
            continue
        dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        public = dst.name.endswith((".pub", ".recipient")) or dst.name in ("platform.toml", "allowed_signers")
        p.write_atomic(dst, safefs.read_bytes(src), mode=0o644 if public else 0o600 if dst.name.endswith((".json", ".env")) else 0o400)


def _tree(p, ctx, env: dict, snap: str, paths: list[str], own: Path, pt: dict, lite: dict, torn: dict) -> None:
    """/etc/paas (its keys are the kit's), the state tree, the ledger, a local desired state and granted directories. What
    is here is moved aside first, so nothing of this machine's own first hour is mixed into it."""
    p.run(["docker", "compose", "-p", ctx.p["edge_project"], "down"], check=False, timeout=300)   # it has the state tree mounted
    own.mkdir(mode=0o700, parents=True, exist_ok=True)
    etc = str(ctx.etc_dir)
    for x in paths:
        if VOL_RE.search(x):
            continue
        aside = own / x.strip("/").replace("/", "-")
        if x != etc and os.path.lexists(x) and not aside.exists():
            shutil.move(x, aside)
        resticcmd.put_tree(p, env, snap, x, x)
    mine = [x for x in paths if not VOL_RE.search(x)]
    for x in mine:                                     # the copies are in the ledger, which is back by now
        _databases(ctx, x, x, lite, torn)
    succession.own_trees(ctx, pt, mine)
    gittrust.take_history(p, ctx, ctx.state / "last_commit")


def _unpaired(ctx, j: dict) -> None:
    """This server is in no pair, whatever the old one was in: its key for the standby is in no backup and no kit. With the old
    server's settings, and a lease among them, it could never reach that standby and stopped its own apps within minutes. Nor is its Docker
    the old one's (lostdata.py)."""
    import standby
    j["standby"] = (standby.load_conf(ctx) or {}).get("host")
    for f in (standby.conf_path(ctx), ctx.state / "standby" / "ship.json", ctx.state / lostdata.STATE):
        f.unlink(missing_ok=True)


def _mountpoint(p, name: str, labels: dict) -> Path:
    if p.run(["docker", "volume", "inspect", name], check=False).returncode != 0:
        p.run(["docker", "volume", "create", *[x for k, v in sorted(labels.items()) for x in ("--label", f"{k}={v}")], name])
    return Path(json.loads(p.run(["docker", "volume", "inspect", name]).stdout)[0]["Mountpoint"])


def _volume(p, ctx, env: dict, snap: str, path: str, name: str, pt: dict, lite: dict, torn: dict) -> None:
    mp = _mountpoint(p, name, succession.labels_of(name, pt))
    resticcmd.put_tree(p, env, snap, path, str(mp), "--sparse")
    _databases(ctx, path, str(mp), lite, torn)         # before the owners move: a copy takes the plain file's
    succession.renumber(str(mp), {}, {}, succession.owner_shift(pt, ctx)["move"])


def _databases(ctx, was: str, now: str, lite: dict, torn: dict) -> None:
    """The consistent copies of what lay below `was`, in place of the plain files below `now`. One that cannot take its place is
    said (`torn`: {path: why}); an app's odd directory does not hold up a whole server."""
    import backuprun
    import sqlitecopy
    stage = backuprun.sqlite_stage(ctx)
    for path, copy in lite.items():
        if path.startswith(was + "/"):
            try:
                with contextlib.suppress(FileNotFoundError):         # its directory went before the files were read
                    sqlitecopy.put_back(stage / Path(copy).parent.name / sqlitecopy.COPY, now, path[len(was) + 1:])
            except OSError as e:
                torn[path] = str(e)[:300]


def _images(p, ctx, env: dict, images: dict, pt: dict) -> int:
    import imagegc
    import recovery
    import standalone
    name = standalone.registry_name(p, ctx.p)
    if name not in standalone.REGISTRY_NAMES:
        raise p.PctlError(f"platform.toml names {name} as the registry: its images are its owner's to restore")
    p.run(["docker", "rm", "-f", name], check=False)
    mp = _mountpoint(p, name, {"paas.platform": "true"})
    root = mp / imagegc.BASE.removeprefix("/var/lib/registry/")
    root.mkdir(mode=0o755, parents=True, exist_ok=True)
    of_a_registry(p, env, images)
    resticcmd.put_tree(p, env, images["snapshot"], str(images["root"]), str(root))
    for ref in images.get("images") or []:
        repo, _, digest = ref.partition("@")
        recovery.image_files(root, repo, digest)       # each file of it is here
    succession.renumber(str(root), {}, {}, succession.owner_shift(pt, ctx)["move"])
    st = os.stat(root / "blobs")
    for d in (root, *root.parents):                    # the ones made here: the registry writes below them too
        if d == mp:
            break
        resticcmd.set_dir(str(d), 0o755, st.st_uid, st.st_gid)
    return len(images.get("images") or [])


def of_a_registry(p, env: dict, images: dict) -> dict[str, int]:
    """{path below the registry's directory: bytes} of the images' snapshot. Whoever holds the repository's password can write one of any
    path: with anything in it that no registry has, nothing of it is restored."""
    import imagegc
    old, out = str(images["root"]), {}
    r = p.run(["restic", "ls", "--json", "--no-lock", images["snapshot"]], env=env, timeout=900)
    for line in r.stdout.splitlines():
        n = json.loads(line)
        x, kind = str(n.get("path") or ""), n.get("type")
        if kind == "file" and _registry_file(imagegc, x, old):
            out[x[len(old) + 1:]] = int(n.get("size") or 0)
        elif x and kind != "dir":
            raise p.PctlError(f"the images' snapshot holds {x[:120]!r}, which no registry has: nothing of it is restored")
    return out


def _registry_file(imagegc, path: str, root: str) -> bool:
    if not path.startswith(root + "/"):
        return False
    x = imagegc.BASE + path[len(root):]
    return bool(imagegc.DATA_RE.match(x) or imagegc.REVISION_RE.match(x) or imagegc.LAYER_RE.match(x))


def _registry(p, step, pt: dict) -> None:
    import standalone
    name = standalone.registry_name(p)
    if name in standalone.REGISTRY_NAMES and p.run(["docker", "volume", "inspect", name], check=False).returncode == 0:
        step("registry", lambda: standalone._start_registry(p, name), f"the image registry {name} runs")


def _services(p, ctx, pt: dict, j: dict, save, step, accept: bool, who: str) -> dict:
    """Every database service, each on its own: one that cannot be restored does not keep the others from coming back."""
    import services
    import svcrestore
    failed: dict[str, str] = {}
    known = pt.get("services") or {}
    for svc in services.all_services(ctx):
        name, rec = svc["name"], known.get(svc["name"]) or {}
        if f"service {name}" in j["done"] or svc.get("stopped"):
            if svc.get("stopped"):
                services.ensure_network(p, ctx, svc)
            continue

        def back(name=name, rec=rec, was=svc.get("restored") or {}):
            if str(was.get("ts") or "") >= j["started"] and not svcrestore.unfinished(ctx, name):     # cut off between its end and this list
                return {"backup": was.get("backup"), "ok": not was.get("differences")}
            _last_backup(p, ctx, pt, svc)
            r = svcrestore.restore(services, p, ctx, name, frm=rec.get("backup") or "latest", accept_differences=accept, who=who)
            j.setdefault("release_commands", {})[name] = r.get("release_commands")
            return r
        try:
            step(f"service {name}", back, lambda r, name=name: f"service {name} from {r['backup']}" + ("" if r["ok"] else ", with differences"))
        except p.PctlError as e:
            failed[name] = str(e).split(": ", 1)[-1][:400]
    return failed


# ----------------------------------------------------------------------------------------------------------- the command
def _line(pt: dict) -> str:
    svcs, apps = pt.get("services") or {}, pt.get("releases") or {}
    said = f"{pt['id']}  {pt['ts'][:16].replace('T', ' ')}  {pt.get('status', '?'):8}  {len(apps)} app(s), {len(svcs)} database(s)"
    if pt.get("missing"):
        said += "  without " + ", ".join(str(m.get("part")) for m in pt["missing"][:4])
    return said


def _proof(res: dict) -> str:
    """`pctl recovery prove` in words: with nothing due it used to answer with three empty lists."""
    out = [f"proven:  {', '.join(res['proved'])}"] if res["proved"] else []
    out += [f"FAILED:  {x}" for x in res["failed"]] + [f"skipped: {k}: {why}" for k, why in res["skipped"].items()]
    return "\n".join(out) or "nothing is due: each was restored and checked within the last week (--all does it again now)"


def command(p, ctx, args) -> tuple[dict | list, str | None, int]:
    """`pctl recovery ...`: (data, text, exit code)."""
    import recovery
    a = args.action
    if a == "list":
        if args.stored:
            pts = [pt for env in months(p, ctx) for pt in _stored_or_none(p, ctx, env)]
        else:
            pts = recovery.points(p, ctx)
        return pts, "\n".join(_line(pt) for pt in pts[:60]) or "no recovery point yet: pctl backup run makes one", 0
    if a == "show" and not args.point:
        import plainwords
        res = if_lost(p, ctx)
        return res, plainwords.recovery(res), 0
    if a == "show":
        got = [pt for pt in recovery.points(p, ctx) if pt["id"].startswith(args.point) or pt["ts"].startswith(args.point)]
        if not got:
            raise p.PctlError(f"no recovery point {args.point!r}: pctl recovery list")
        return {k: v for k, v in got[0].items() if k not in ("keys", "_snapshot")}, None, 0
    if a == "prove":
        with p.locked(ctx, "proof"):
            res = recovery.prove(p, ctx, who=ctx.actor or "cli", everything=args.all)
        return res, _proof(res), 1 if res["failed"] else 0
    ctx.restoring = True                               # this is the one command an unfinished restore does not refuse
    with _alone(p, ctx):
        if not args.yes:
            _ctx, pt, env, j = begin(p, ctx, args.kit, args.point, args.repository)
            res = {**plan(p, ctx, pt, env), **({"goes_on": f"{len(j['done'])} steps are done"} if j and j.get("done") else {})}
            if args.kit and not (j and j.get("started")):
                shutil.rmtree(work_dir(ctx) / "kit", ignore_errors=True)
            return res, _said(res), 0
        res = restore(p, ctx, args.kit, args.point, args.repository, who=ctx.actor or "cli",
                      accept_differences=args.accept_differences, start=not args.no_start)
    return res, None, 0 if res["ok"] else 1


@contextlib.contextmanager
def _alone(p, ctx):
    try:
        with p.locked(ctx, "recovery", blocking=False):
            yield
    except BlockingIOError:
        raise p.PctlError("another pctl recovery restore is running") from None


def _stored_or_none(p, ctx, env: dict) -> list[dict]:
    import recovery
    if p.run(["restic", "cat", "config", "--no-lock"], env=env, check=False, timeout=300).returncode != 0:
        return []                                      # a month that has no repository
    return recovery.stored(p, ctx, env)


def _said(res: dict) -> str:
    out = [f"recovery point {res['point']} of {res['from']} ({res['age_hours']} h ago, {res['status']}); {res['written_after']}",
           "apps:      " + (", ".join(f"{k} at {v}" for k, v in res["apps"].items()) or "as the platform's state says"),
           "databases: " + (", ".join(f"{k} ({v})" for k, v in res["databases"].items()) or "none"),
           "volumes:   " + (", ".join(res["volumes"][:STEPS_SHOWN]) or "none") + (f" and {len(res['volumes']) - STEPS_SHOWN} more"
                                                                             if len(res["volumes"]) > STEPS_SHOWN else ""),
           f"images:    {res['images']} built on the old server"]
    out += [f"missing:   {m}" for m in res["missing"]]
    if res.get("goes_on"):
        out.append(f"an earlier run was cut off; {res['goes_on']}")
    return "\n".join([*out, "", "Nothing was changed. The same command with --yes does it."])
