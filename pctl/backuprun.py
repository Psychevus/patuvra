"""One backup run: every database of every service, then the files, and one result that is "ok" only when all of it is.

Until 0.25 "the backup" was the snapshot of the files; the databases' dumps came after it as best effort. A dump that
failed left one event behind, the run ended "succeeded", and the protection level, the doctor, the metrics and the unit
stayed green for as long as nobody read that event. A temporary file that an app removed at the wrong moment did
the opposite: it failed the files, and no database was dumped that night.

    run(p, ctx)            the nightly run and `pctl backup run`
    volumes(p, ctx)        the app volumes a backup takes: by the live releases' [backup] volumes, and by label
    not_backed_up(p, ctx)  volumes an app writes to that no backup takes
    findings(p, ctx, bk)   what the doctor says about all of this
    svcrecord.dump_age_h(p, svc)     hours since a service's last complete dump

The order: the repository, the point-in-time base backups, the dumps, consistent copies of the SQLite files
(sqlitecopy.py), the files, the images built on this server, and last the recovery point (recovery.py): the record that
names what of all this belongs together. The state directory with the dumps' manifests and the release commands' ledger
are part of the same night's files; a service whose apps got another release while it was dumped is dumped once more.
Each part is tried whatever happened to the others; each failure is an event of its own; and the run is recorded in
root's ledger as

    {"ok", "status": "ok" | "partial" | "failed", "failed": [{"part", "error"}], "services": {name: {...}}, "point",
     "snapshot", "files", "bytes", "seconds", "vanished", "in_motion", "sqlite", "last_ok": {"ts", "snapshot"}}

"partial": something was stored and something was not. It ends with an error (the unit fails, `pctl backup run` exits
1), and what did work is stored and counted.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import subprocess
import time
from pathlib import Path

import clock
import deepwalk
import issues
import lostdata
import resticcmd
import svcrecord
import written


UNREAD_NAMED = 5


# ------------------------------------------------------------------------------------------------ what is backed up
def volumes(p, ctx) -> list[str]:
    """The Docker volumes a backup takes: what the live releases ask for ([backup] volumes in paas.toml), and every
    volume labelled when it was made (the services' own, and what an app asked for then). A label cannot be changed
    afterwards, so a volume added to [backup] after its first deploy was never backed up, and nothing said so.
    A volume taken off the list stays in the backups until it is removed: leaving data out is not done by omission.
    And the data of a stopped service: it is not dumped while it is down, so with one repository a month its last dump
    expired while the record said "backed up". Nothing writes to it, so a plain copy is a whole one."""
    names = p.run(["docker", "volume", "ls", "-q", "--filter", "label=paas.backup=true"]).stdout.split()
    there = None
    for v in stopped_volumes(ctx):
        if v not in names and p.run(["docker", "volume", "inspect", v], check=False).returncode == 0:
            names.append(v)
    for app, env in p.all_active(ctx):
        spec = p.stored_spec(ctx, app, env, (ctx.active(app, env) or {}).get("release", "-"))
        if spec is None:                 # its files are damaged: which volumes it wants kept is not known, so all of them are
            there = there if there is not None else set(p.run(["docker", "volume", "ls", "-q"]).stdout.split())
            names += sorted(x for x in there if x.startswith(p.vol_name(app, env, "")) and x not in names)
            continue
        for v in (spec.get("meta") or {}).get("backup_volumes") or []:
            name = p.vol_name(app, env, v)
            if name in names or v not in ((spec.get("compose") or {}).get("volumes") or {}):
                continue
            there = there if there is not None else set(p.run(["docker", "volume", "ls", "-q"]).stdout.split())
            if name in there:
                names.append(name)
    return names


def not_here(p, ctx) -> dict[str, str]:
    """{volume: whose} of what a live release wants kept, or a stopped service holds, and this server does not have. It was left out without a
    word, and the run was called whole (R14-308). A service that should run says so itself: it cannot be dumped."""
    want = {v: "a stopped service" for v in stopped_volumes(ctx)}
    for app, env in p.all_active(ctx):
        spec = p.stored_spec(ctx, app, env, (ctx.active(app, env) or {}).get("release", "-")) or {}
        want.update({p.vol_name(app, env, v): f"{app}/{env}" for v in (spec.get("meta") or {}).get("backup_volumes") or []
                     if v in ((spec.get("compose") or {}).get("volumes") or {})})
    return {v: want[v] for v in lostdata.missing(p, want) or []} if want else {}


def stopped_volumes(ctx) -> list[str]:
    import services
    import svcrestore
    return [v for s in services.all_services(ctx) if s.get("stopped") for v in svcrestore.data_volumes(s)]


def not_backed_up(p, ctx) -> dict[str, list[str]]:
    """{"app/env": [volume]}: what a live release can write to and no backup takes (previews left out). One that a backup should take and that
    is gone is told where that is told: it was named here too, with the advice to put it on the list it is on."""
    taken, out = {*volumes(p, ctx), *not_here(p, ctx)}, {}
    for app, env in p.all_active(ctx):
        if p.PREVIEW_RE.match(env):
            continue
        spec = p.stored_spec(ctx, app, env, (ctx.active(app, env) or {}).get("release", "-")) or {}
        for svc in ((spec.get("compose") or {}).get("services") or {}).values():
            for m in (svc or {}).get("volumes") or []:
                if isinstance(m, dict) and m.get("type") == "volume" and m.get("source") and not m.get("read_only") \
                        and p.vol_name(app, env, m["source"]) not in taken:
                    have = out.setdefault(f"{app}/{env}", [])
                    if m["source"] not in have:
                        have.append(m["source"])
    return out


def paths(p, ctx) -> list[str]:
    import jobs
    out = [str(ctx.state), "/etc/paas"]
    if jobs.mirror_dir(ctx).is_dir():     # root's ledger: which release commands ran (a restore without it ran them again)
        out.append(str(jobs.mirror_dir(ctx)))
    origin = str(ctx.p.get("repo_url") or "")
    if origin.startswith("/") and os.path.isdir(origin):   # a local origin is the only copy of desired state
        out.append(origin)
    for v in volumes(p, ctx):
        out.append(json.loads(p.run(["docker", "volume", "inspect", v]).stdout)[0]["Mountpoint"])
    return out + p.host_dir_paths(ctx)      # granted host directories hold app data (uploaded media, ...)


def safe_digest(dir_fd: int | None, name: str, cap: int = 512 * 1024 * 1024, seen: list | None = None) -> str | None:
    """Hash a regular file without following symlinks; huge/sparse files are recorded by size only. `seen`: gets what
    the file was before it was read (see changed())."""
    import stat as _stat
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not _stat.S_ISREG(st.st_mode):
            return None
        if seen is not None:
            seen.append(written.now(fd))
        if st.st_size > cap:
            return f"size:{st.st_size}"
        h = hashlib.sha256()
        while chunk := os.read(fd, 1 << 20):
            h.update(chunk)
        return h.hexdigest()
    finally:
        os.close(fd)


def changed(signs: dict[str, tuple]) -> list[str]:
    """The files that were written or replaced since their manifest entry was made: what the snapshot holds of them is
    whatever was there while it was read. Not a failure, and said by name."""
    out = []
    for path, was in signs.items():
        try:
            now = written.sign(os.stat(path, follow_symlinks=False))
        except OSError:
            now = None
        if now != was:
            out.append(path)
    return sorted(out)


LISTED = 200_000          # files, and
LISTED_BYTES = 48 << 20   # of the list itself: the restore test reads it in one piece (safefs.READ_MAX)


def file_manifest(dirs: list[str], signs: dict | None = None, over: dict | None = None) -> dict:
    """{path: digest} of the files below `dirs`. A server with more of them than the list takes has the rest in its
    backup all the same, and nothing compares those: `over` gets how many they are, by directory."""
    man, room = {}, LISTED_BYTES
    for base in dirs:
        if not os.path.isdir(base) or os.path.islink(base):
            continue
        for root, _dirs, files, dfd in deepwalk.walk(base):
            for fn in files:
                if len(man) >= LISTED or room < 0:
                    if over is not None:
                        over[base] = over.get(base, 0) + 1
                    continue
                path, seen = os.path.join(root, fn), []
                d = safe_digest(dfd, fn, seen=seen)
                if d:
                    man[path] = d
                    room -= len(json.dumps(path)) + len(d) + 7
                    if signs is not None:
                        signs[path] = seen[0]
    return man


def app_files(p, ctx, src: list[str]) -> list[str]:
    """Of what a backup takes, the directories that apps write: their volumes and what they were granted. Of two granted
    directories one may lie in the other, and each file is asked for once."""
    out = list(dict.fromkeys([*[x for x in src if "/volumes/" in x], *p.host_dir_paths(ctx)]))
    return [x for x in out if not any(x.startswith(o + "/") for o in out)]


# ------------------------------------------------------------------------------------------------------------ a run
AGAIN_H = (1, 2, 4)       # hours after a run whose target was away
AWAY = "not tried: the backup target stopped answering during this run"


def _unread(errors: dict[str, bool], copied: set[str]) -> list[str]:
    """Of the files that restic stored without (True: it was not there any more), those that a backup has to have. A program makes a journal or a
    `data.json.tmp` anew at every write: gone for restic and there again now, by the same name. A journal beside a database of which the backup has a
    whole copy is nothing to miss; any other counts when it is there at every look for a second."""
    at_hand = [x for x in errors if os.path.lexists(x)]
    comes = [x for x in at_hand if errors[x] and not (x.endswith(("-journal", "-wal", "-shm")) and x.rpartition("-")[0] in copied)]
    looks = 0
    while comes and looks < 20:
        looks += 1
        time.sleep(0.05)
        comes = [x for x in comes if os.path.lexists(x)]
    return [x for x in at_hand if not errors[x] or x in comes]


def _files(p, ctx, env: dict, fail) -> dict:
    """The files' snapshot. restic exits 3 when it stored a snapshot without some source file: one that is gone by
    now was a temporary file and is only counted; one that is still there could not be read, and that is a failure."""
    import livecopy
    import sqlitecopy
    src, stage = paths(p, ctx), sqlite_stage(ctx)
    apps, tags, signs, over = app_files(p, ctx, src), ["--tag", "paas"], {}, {}
    lite = livecopy.copy_all(p, apps, stage)
    plain = {x["path"]: livecopy.state(x["path"]) for x in lite["failed"]}
    try:
        data = json.dumps(file_manifest(apps, signs=signs, over=over), indent=1)
        p.write_atomic(ctx.state / "backup" / "manifest.json", data)
        # the manifest lies in the state tree (so it rides the snapshot), which the broker can write; the
        # snapshot carries root's digest of it as a tag, and the restore test trusts only a manifest that matches
        tags += ["--tag", p.MANIFEST_TAG + hashlib.sha256(data.encode()).hexdigest()]
    except Exception as e:  # noqa: BLE001 - never silently skip a backup: say it and go on without a manifest
        fail("manifest", e)
    try:
        r = p.run(["restic", "backup", "--json", *tags, "--exclude", "/etc/paas/keys",
                   "--exclude", str(ctx.state / "repo"), "--exclude", str(stage.with_name(sqlitecopy.SHIPPING)), *src],
                  env=env, check=False, timeout=7200)
        moving = changed(signs)
        busy = {x for x, was in plain.items() if livecopy.state(x) != was}
    finally:
        sqlitecopy.discard(stage)
    summary, unread = {}, {}
    for line in (r.stdout or "").splitlines() + (r.stderr or "").splitlines():
        with contextlib.suppress(json.JSONDecodeError):
            rec = json.loads(line)
            if isinstance(rec, dict) and rec.get("message_type") == "summary":
                summary = rec
            elif isinstance(rec, dict) and rec.get("message_type") == "error" and rec.get("item"):
                x = str(rec["item"])
                unread[x] = unread.get(x, True) and "no such file or directory" in str(rec.get("error"))
    snap = summary.get("snapshot_id")
    still = _unread(unread, {x["path"] for x in lite["copies"]})
    if r.returncode not in (0, 3) or not snap:
        fail("files", RuntimeError(f"restic exit {r.returncode}: {p.tail_text(r.stderr, 300)}"))
    elif still:
        fail("files", RuntimeError(f"{len(still)} file(s) could not be read: {', '.join(still[:UNREAD_NAMED])}"
                                   + (" and more" if len(still) > UNREAD_NAMED else "")))
    elif r.returncode == 3 and not unread:
        fail("files", RuntimeError(f"restic could not read some files: {p.tail_text(r.stderr, 300)}"))
    for x in lite["failed"]:                      # one that nothing wrote to meanwhile is whole in the plain copy
        if x["path"] in busy:
            fail(f"sqlite:{x['path']}", RuntimeError(f"written during the backup, and a consistent copy failed: {x['error']}"))
    return {"snapshot": snap, "files": summary.get("total_files_processed"), "bytes": summary.get("total_bytes_processed"),
            "paths": len(src), "_paths": src, "_moving": moving, "_sqlite": lite["copies"],
            **({"in_motion": len(moving)} if moving else {}), **({"sqlite": len(lite["copies"])} if lite["copies"] else {}),
            **({"not_compared": sum(over.values()), "_over": over} if over else {}),
            **({"vanished": len(unread) - len(still)} if len(unread) > len(still) else {})}


def sqlite_stage(ctx) -> Path:
    import jobs
    return jobs.mirror_dir(ctx) / "sqlite-copies"


def run(p, ctx) -> dict:
    env = p.backup_env(ctx)
    import services
    t0, failed, done = p.now(), [], {}

    def fail(part: str, e: Exception) -> None:
        err = p.tail_text(p.redact(str(e) or type(e).__name__), 300)
        failed.append({"part": part, "error": err})
        ctx.event("backup.failed", stage=part, error=err)

    code, why = resticcmd.repository(p, env)
    if code != 0:                                 # nothing can be stored: said once, not once for every service
        fail("repository", p.PctlError(why or "restic init failed"))
        return _end(p, ctx, {"seconds": round(p.now() - t0, 1)}, failed, done, away=code == 1)
    # a restic process that died holding a lock (killed, OOM, power loss) would block every later backup
    # until someone runs unlock by hand; plain `restic unlock` removes only such stale locks (their process
    # is gone from this host, or they went 30 minutes without a refresh), never a live one
    away = False                                  # the target stopped answering: nothing more is tried tonight

    def still_there() -> bool:
        return resticcmd.ask_target(p, env, limit=120)[0] == 0

    try:
        p.run(["restic", "unlock"], check=False, env=env, timeout=600)
    except subprocess.TimeoutExpired:
        away = not still_there()
    svcs = [s for s in services.all_services(ctx) if not s.get("stopped")]    # a stopped one was backed up then
    for svc in svcs:                             # point-in-time recovery: tonight's base backup rides this snapshot
        if (archive := services.archive_of(svc)) and archive.on(svc):
            try:
                archive.maintain(services, p, ctx, svc["name"])
            except Exception as e:  # noqa: BLE001 - one service must not stop the others; it is part of the result
                fail(f"pitr:{svc['name']}", e)
    import svcrecord
    for name, why in svcrecord.unusable(services, ctx).items():          # not backed up, so not a backup that ended well
        fail(f"service:{name}", services.ServiceError(why))
        done[name] = {"ok": False}
    before = serving(p, ctx, services, svcs)
    for svc in svcs:
        if away:
            failed.append({"part": f"service:{svc['name']}", "error": AWAY})
            done[svc["name"]] = {"ok": False}
            continue
        try:
            got = services.backup(p, ctx, svc["name"])
            done[svc["name"]] = {"ok": True, "databases": len(got.get("items") or [])}
        except Exception as e:  # noqa: BLE001 - as above
            fail(f"service:{svc['name']}", e)
            done[svc["name"]] = {"ok": False}
            away = not still_there()
    for name in [n for n, rel in serving(p, ctx, services, svcs).items() if rel != before[n] and done[n]["ok"] and not away]:
        try:                                     # a release (and its migration) went live meanwhile: a dump with it
            services.backup(p, ctx, name)
            done[name]["again"] = True
        except Exception as e:  # noqa: BLE001 - the first dump stands; the point says which release it is from
            p.log("warn", "service not dumped again after a deploy", service=name, error=p.redact(str(e))[:200])
    res, images = {}, {}
    if not away:
        before_files = len(failed)
        try:
            if gone := not_here(p, ctx):
                fail("volumes", p.PctlError(f"{len(gone)} not on this server, and so not in this backup: "
                                            + "; ".join(f"{v} ({of})" for v, of in gone.items())))
            res = _files(p, ctx, env, fail)
        except Exception as e:  # noqa: BLE001 - docker away, a volume that vanished: the dumps are stored all the same
            fail("files", e)
        away = len(failed) > before_files and not still_there()
    else:
        failed.append({"part": "files", "error": AWAY})
    import recovery
    if not away:
        try:
            images = recovery.store_images(p, ctx, env)
        except Exception as e:  # noqa: BLE001 - as above
            fail("images", e)
    else:
        failed.append({"part": "images", "error": AWAY})
    extra = {k: res.pop(k) for k in ("_paths", "_moving", "_sqlite", "_over") if k in res}
    if res.get("snapshot"):
        try:                                     # last: without this record there is no recovery point
            res["point"] = recovery.make_point(p, ctx, env, res, extra, done, failed, images)["id"]
        except Exception as e:  # noqa: BLE001 - as above
            fail("recovery-point", e)
    out = _end(p, ctx, {**res, "seconds": round(p.now() - t0, 1)}, failed, done, away)
    import retention
    return {**out, **retention.after_run(p, ctx, env)}


def serving(p, ctx, services, svcs: list[dict]) -> dict[str, dict]:
    """{service: {"app/env": release}} of the apps bound to each service."""
    out = {}
    for s in svcs:
        out[s["name"]] = {k: (ctx.active(*k.split("/", 1)) or {}).get("release") for k in services.bound_apps(ctx, s["name"], p)}
    return out


def again(p, ctx, seen: dict) -> list[str]:
    """For the watchdog: a night's run whose target was away is started again one, two and four hours after it ended, so that an
    outage of an hour does not cost the server a day of its data. Only where the timer is on: a run by hand on a
    server without it is its owner's. `seen` is the caller's: one start for each run that failed."""
    last = p.backup_record(ctx).get("run") or {}
    tries, h = int(last.get("away") or 0), clock.age_h(last.get("ts"), p.now())
    if not 0 < tries <= len(AGAIN_H) or h is None or not AGAIN_H[tries - 1] <= h < 12 or seen.get("after") == last["ts"]:
        return []
    if p.run(["systemctl", "is-active", "paas-backup.timer"], check=False, timeout=30).stdout.strip() != "active":
        return []
    seen["after"] = last["ts"]
    p.run(["systemctl", "start", "--no-block", "paas-backup.service"], check=False, timeout=30)
    return [f"backup: started again, the target was away {h:.0f} h ago"]


def _end(p, ctx, res: dict, failed: list[dict], done: dict, away: bool = False) -> dict:
    stored = bool(res.get("snapshot")) or any(d["ok"] for d in done.values())
    status = "ok" if not failed else "partial" if stored else "failed"
    before = p.backup_record(ctx).get("run") or {}
    last_ok = {"ts": p.iso(), "snapshot": res.get("snapshot")} if status == "ok" else complete(before)
    if away:                                         # how many runs in a row, for again(); a night starts at one
        h = clock.age_h(before.get("ts"), p.now())
        res = {**res, "away": 1 + (int(before.get("away") or 0) if h is not None and h < 12 else 0)}
    p.backup_note(ctx, "run", ok=status == "ok", status=status, failed=failed[:20], services=done, last_ok=last_ok, **res)
    out = {**res, "status": status, "services": done, **({"failed": failed} if failed else {})}
    if status == "ok":
        ctx.event("backup.succeeded", **{k: v for k, v in res.items() if v is not None})
    else:
        ctx.event("backup.incomplete", status=status, snapshot=res.get("snapshot"), parts=[f["part"] for f in failed][:20])
    if res.get("snapshot"):
        try:                        # this month's deletion protection, proven with the backups' own key
            out["lock"] = p.backup_lock_check(ctx)
        except Exception as e:  # noqa: BLE001 - never turns a backup into a failure
            p.log("warn", "deletion protection not checked", error=p.redact(str(e))[:200])
    if failed:
        what = "; ".join(f"{f['part']}: {f['error']}" for f in failed[:4]) + (" and more" if len(failed) > 4 else "")
        raise p.PctlError(("backup failed: " if status == "failed" else "backup incomplete, everything else is stored: ") + what,
                          hint=next_step(failed))
    return out


def next_step(failed: list[dict]) -> str:
    part = str((failed or [{}])[0].get("part") or "")
    if part == "repository" or any(f.get("error") == AWAY for f in failed):
        return resticcmd.next_step(str(failed[0].get("error") or ""))
    if part.startswith("service:"):
        return f"pctl service backup {part.split(':', 1)[1]}   (the same dump, by hand), then pctl backup run"
    if part.startswith("pitr:"):
        return f"pctl service pitr status {part.split(':', 1)[1]}, then pctl backup run"
    if part == "volumes":
        return "pctl doctor   (what is gone, and how it comes back), then pctl backup run"
    return "free space or fix what cannot be read, then pctl backup run"


def complete(run: dict | None) -> dict | None:
    """{"ts", "snapshot"} of the last complete run a run's record knows of (before 0.26 only good runs were recorded)."""
    run = run if isinstance(run, dict) else {}
    if run.get("ok", True) and run.get("ts"):
        return {"ts": run["ts"], "snapshot": run.get("snapshot")}
    return run.get("last_ok") if isinstance(run.get("last_ok"), dict) else None


# --------------------------------------------------------------------------------------------- what the doctor says
PROOF_STALE_D = 21             # the proof runs weekly (paas-proof.timer): three weeks without one is no accident


def unproven(p, ctx, bk: dict) -> list[dict]:
    """The weekly proof could not restore something, or something has not been restored for weeks."""
    import services
    proof, now = bk.get("proof") or {}, p.now()

    def days(ts) -> int | None:
        with contextlib.suppress(ValueError, TypeError):
            return int((now - p.parse_iso(ts)) // 86400)
        return None
    out = []
    if proof.get("failed"):
        out.append(issues.finding(
            "high", "A backup could not be restored in the weekly proof", [f"{proof.get('ts')}: {str(x)[:240]}" for x in proof["failed"][:5]],
            [{"text": "What does not restore in a throw-away copy today does not restore on a new server either", "confidence": "high"}],
            [issues.act("sudo pctl recovery prove --all", "safe", "try again and see the error"),
             issues.act("sudo pctl backup run", "changes-state", "a new backup, then prove it")], subject="recovery-proof"))
    old = [f"{s['name']}: last proven {n} days ago" for s in services.all_services(ctx) if not s.get("stopped") and s.get("last_backup")
           and (n := days((s.get("last_drill") or {}).get("ts") or s.get("created"))) is not None and n > PROOF_STALE_D]
    if (n := days((bk.get("last_restore_test") or {}).get("ts"))) is not None and n > PROOF_STALE_D:
        old.append(f"files: last proven {n} days ago")
    if old:
        why = [f"{k}: {v}" for k, v in (proof.get("skipped") or {}).items()] if isinstance(proof.get("skipped"), dict) else []
        out.append(issues.finding("medium", f"{len(old)} backup(s) have not been restored for more than {PROOF_STALE_D} days",
                                 [*old[:5], *(["the last proof left out: " + "; ".join(why)[:300]] if why else [])],
                                 actions=[issues.act("systemctl status paas-proof.timer"), issues.act("sudo pctl recovery prove", "safe")],
                                 subject="recovery-proof-age"))
    return out


def findings(p, ctx, bk: dict) -> list[dict]:
    """The last run was not complete; a service whose last dump is older than a night; app data no backup takes."""
    import services
    out = []
    if not bk.get("configured"):
        return out                                   # the doctor says that backups are not configured at all
    last = bk.get("last_run") if isinstance(bk.get("last_run"), dict) else {}
    bad = [f for f in last.get("failed") or [] if isinstance(f, dict)]
    if last and not last.get("ok"):
        ok = (last.get("last_ok") or {}).get("ts")
        out.append(issues.finding(
            "high", "The last backup " + ("is incomplete" if last.get("status") == "partial" else "failed"),
            [f"{last.get('ts')}: {len(bad) or 'some'} part(s) not stored" + (
                "; everything else is" if last.get("status") == "partial" else ""),
             *[f"{f.get('part')}: {str(f.get('error') or '')[:200]}" for f in bad[:4]],
             f"last complete backup: {ok or 'none recorded'}",
             *([f"the target was away; it is tried again by itself {AGAIN_H[last['away'] - 1]} h after that"]
               if 0 < int(last.get("away") or 0) <= len(AGAIN_H) else [])],
            actions=[issues.act(next_step(bad), "changes-state"), issues.act("journalctl -u paas-backup.service -n 50")],
            subject="backup-run"))
    for svc in services.all_services(ctx):
        h = None if svc.get("stopped") else svcrecord.dump_age_h(p, svc)
        err = (svc.get("backup_failed") or {}).get("error") if isinstance(svc.get("backup_failed"), dict) else None
        old = h is not None and h > svcrecord.DUMP_STALE_H
        if svc.get("stopped") or not (old or (err and f"service:{svc['name']}" not in [f.get("part") for f in bad])):
            continue                                 # its failure in the last run is said above
        ever = (svc.get("last_backup") or {}).get("ok")
        out.append(issues.finding(
            "high", f"Service {svc['name']}: " + ("the last dump did not complete" if not old else
                                                  f"the last dump is {h:.0f} h old" if ever else
                                                  f"no dump yet, {h:.0f} h after it was made"),
            [f"kind {svc.get('kind')}; a dump is made every night", *([f"the last try: {str(err)[:240]}"] if err else [])],
            actions=[issues.act(f"pctl service backup {svc['name']}", "changes-state", "run it by hand to see the error"),
                     issues.act("systemctl status paas-backup.timer")], subject=f"svc:{svc['name']}"))
    out += unproven(p, ctx, bk)
    out_of = not_backed_up(p, ctx)
    if out_of:
        names = [f"{k}: {', '.join(v)}" for k, v in sorted(out_of.items())]
        out.append(issues.finding(
            "low", f"{len(out_of)} environment(s) write to volumes that no backup takes",
            [*names[:6], *(["and more"] if len(names) > 6 else []),
             "fine for a cache; a database file or uploads there exist once, on this disk"],
            actions=[issues.act('[backup] volumes = ["NAME"] in the app\'s paas.toml, then push', "changes-state",
                               "the next night takes it, also when the volume exists already")], subject="backup-volumes"))
    return out
