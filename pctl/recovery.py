"""Recovery points: one record that names what belongs together, and the restore test and overview that read it.

Until 0.25 a night's backup was several snapshots without a common name: the files first, the databases after them, so
the files of night N held the record of the dumps of night N-1, and the ledger of the release commands was in none of
them. After a total loss a person had to pick ages by hand, and a restored host ran migrations again that the restored
database already had. Now the databases come first, the files after them, and the record last:

    {"v": 1, "id": "rp-20261222T031502Z-1a2b3c4d", "ts", "version", "status": "complete" | "partial", "missing": [...],
     "git": {"commit", "origin"}, "releases": {"shop/production": {"release", "images": [...]}},
     "services": {"main": {"kind", "image", "backup": its time, "snapshots": [...]} or {"stopped": true, "volumes": [...]}},
     "files": {"snapshot", "paths", "in_motion": [...], "sqlite": [{"path", "copy"}]},
     "images": {"snapshot", "releases": [...], "absent": [...]}, "remap_base", "ids": {"paas-broker": 997}, "keys": {...}}

Without the record there is no recovery point, so a night that was cut off can never be offered as one. It is stored
as a small snapshot of its own (tag "recovery-point"), for a new machine, and in root's ledger, for this one.

    make_point(...)              called at the end of a backup run (backuprun.py)
    points(p, ctx)               what this server recorded, newest first
    stored(p, ctx, env)          what the repository holds, newest first (a new machine has nothing else)
    adopt(p, ctx, env)           those, into this server's record: the last step of a restore
    store_images(p, ctx, env)    the images built here, of the releases that serve and the ones before them
    restore_test(p, ctx)         the newest files' snapshot, restored and compared (files in motion are named)
    prove(p, ctx)                the weekly proof: that test, and a drill of every service whose proof is old
    overview(p, ctx)             if this server disappeared now

Putting a whole server back is hostrestore.py."""
from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import subprocess
import tempfile
from pathlib import Path

import clock
import safefs
import succession

TAG, IMAGES_TAG = "recovery-point", "paas-images"
RECORD, FILE = "recovery-points.jsonl", "recovery-point.json"
KEEP = 400                                  # records in root's ledger
MOTION_NAMED = 20000                        # files written while they were copied, by name
PROOF_DAYS = 7
WHOLE = "pctl recovery restore"             # the source of a drill that put the whole server back on another machine
ID_RE = re.compile(r"rp-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}")


# ------------------------------------------------------------------------------------------------------- the record
def _file(ctx) -> Path:
    import jobs
    return jobs.mirror_dir(ctx) / RECORD


def points(p, ctx) -> list[dict]:
    out = []
    with contextlib.suppress(FileNotFoundError):
        for line in safefs.read_text(_file(ctx), errors="replace", limit=64 << 20).splitlines():
            with contextlib.suppress(ValueError):
                r = json.loads(line)
                if isinstance(r, dict) and ID_RE.fullmatch(str(r.get("id") or "")):
                    out.append(r)
    return clock.newest_first(out, lambda r: r.get("ts"))


def stored(p, ctx, env: dict, limit: int = 60, known: set[str] | None = None) -> list[dict]:
    """The repository's own recovery points. A record is read from the repository each time: whoever holds its
    password could write one, exactly as they could write the snapshots it names; root's ledger is not asked, because a
    new machine has none."""
    r = p.run(["restic", "snapshots", "--json", "--tag", TAG, "--no-lock"], env=env, timeout=300)
    snaps = clock.newest_first(json.loads(r.stdout or "[]"), lambda s: s.get("time", ""))
    out = []
    for s in [x for x in snaps if not (known and known & set(x.get("tags") or []))][:limit]:
        d = p.run(["restic", "dump", "--no-lock", s["id"], "/" + FILE], env=env, check=False, timeout=300)
        with contextlib.suppress(ValueError):
            rec = json.loads(d.stdout or "")
            if isinstance(rec, dict) and ID_RE.fullmatch(str(rec.get("id") or "")):
                out.append({**rec, "_snapshot": s["id"]})
    return out


def adopt(p, ctx, env: dict) -> int:
    """What the repository holds and this server's ledger does not. The record of a night is written after its files are
    stored, so a restored ledger never names the night it came from: the restore test then called the files that were
    being written that night damaged, and retention did not know which of its snapshots belong together."""
    new = stored(p, ctx, env, limit=KEEP, known={pt["id"] for pt in points(p, ctx)})
    for pt in reversed(new):
        _keep(p, ctx, {**pt, "adopted": True})         # whoever holds the repository's password could have written it (foreign_paths)
    return len(new)


def taken_from(p, ctx, pt: dict | None, kit: bool) -> None:
    """Root's record of the backups after a restore from `pt`. The one that came back with it was written the night before:
    it called the newest backup a day older than it is, or said there was none, and did not know of a kit made since. None: it was an export,
    and that is no backup."""
    import backuprun
    import recoverykit
    was = p.backup_ledger_data(ctx)
    if pt and str((was.get("run") or {}).get("ts") or "") < pt["ts"]:
        ok = pt.get("status") == "complete"
        p.backup_note(ctx, "run", ts=pt["ts"], ok=ok, status="ok" if ok else "partial", failed=pt.get("missing") or [],
                      services={n: {"ok": bool(s.get("ok"))} for n, s in (pt.get("services") or {}).items() if not s.get("stopped")},
                      last_ok={"ts": pt["ts"], "snapshot": pt["files"]["snapshot"]} if ok else backuprun.complete(was.get("run")),
                      snapshot=pt["files"]["snapshot"], point=pt["id"], paths=len(pt["files"].get("paths") or []))
    if kit:                                        # it was opened somewhere else, which is all its code would show
        recoverykit.used(p, ctx)


def _keep(p, ctx, pt: dict) -> None:
    import jobs
    jobs.make_ledger(ctx)
    f = _file(ctx)
    p.rotate_history(f, max_bytes=32 << 20, keep_lines=KEEP)
    p.append_jsonl(f, pt)
    with p.safefs.ropen(f, "rb") as h:
        os.fchmod(h.fileno(), 0o600)


def _releases(p, ctx) -> dict:
    import imagegc
    out = {}
    for app, env in p.all_active(ctx):
        act = ctx.active(app, env) or {}
        rec = {"release": act.get("release")}
        with contextlib.suppress(p.PctlError, OSError, ValueError, KeyError):      # a release whose record is damaged
            rec["images"] = imagegc.images_of(p.stored_spec(ctx, app, env, act["release"]) or {})
        out[f"{app}/{env}"] = rec
    return out


def _named(paths: list[str]) -> list[str]:
    return [m.group(1) for x in paths if (m := re.search(r"/volumes/([A-Za-z0-9][A-Za-z0-9_.-]*)/_data$", x))]


def _services(ctx, done: dict, dumps: dict | None = None) -> dict:
    import services
    import svcrestore
    out = {}
    for s in services.all_services(ctx):
        rec = {"kind": s.get("kind"), "image": s.get("image")}
        if s.get("stopped"):
            rec.update(stopped=True, volumes=svcrestore.data_volumes(s))
        else:
            man = services.last_backup_manifest(ctx, s["name"]) if dumps is None else dumps.get(s["name"])
            if man:
                rec.update(backup=man["ts"], at=svcrestore.data_from(man), snapshots=svcrestore.snapshot_ids(man))
            rec["ok"] = bool((done.get(s["name"]) or {}).get("ok"))
        out[s["name"]] = rec
    return out


def point(p, ctx, env: dict, res: dict, extra: dict, done: dict, failed: list[dict], images: dict, dumps: dict | None = None) -> dict:
    """What belongs together of what was just stored. `dumps`: the records of the services' dumps, where this server's own do not have them: an export's
    (export.py), which goes with them to a server that has never seen it."""
    now = dt.datetime.now(dt.timezone.utc)
    moving = extra.get("_moving") or []
    commit = p.git(ctx, "-C", str(ctx.repo), "rev-parse", "HEAD", check=False).stdout.strip() if ctx.repo.exists() else ""
    pt = {"v": 1, "id": f"rp-{now.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}", "ts": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
          "version": p.VERSION, "instance": p.instance_identity(ctx.p).get("id"),
          "status": "partial" if failed else "complete", "missing": failed[:20],
          "git": {"commit": commit or None, "origin": "local" if str(ctx.p.get("repo_url") or "").startswith("/") else "remote"},
          "releases": _releases(p, ctx), "services": _services(ctx, done, dumps), **({"dumps_here": dumps} if dumps is not None else {}),
          "files": {"snapshot": res["snapshot"], "paths": extra.get("_paths") or [], "volumes": succession.volume_labels(p, _named(extra.get("_paths") or [])),
                    "host_dirs": p.host_dir_paths(ctx), "sqlite": extra.get("_sqlite") or [],
                    "in_motion": moving[:MOTION_NAMED], **({"in_motion_total": len(moving)} if len(moving) > MOTION_NAMED else {}),
                    **({"not_compared": extra["_over"]} if extra.get("_over") else {})},
          "images": images, "remap_base": succession.remap(ctx), "ids": succession.ids(),
          "units": succession.units(p), "keys": p.recovery_key_digests(ctx),
          **({"epoch": env["RESTIC_REPOSITORY"].rsplit("/", 1)[-1]} if env.get("RESTIC_EPOCH") == "monthly" else {})}
    return pt


def store_point(p, env: dict, pt: dict) -> str | None:
    r = p.run(["restic", "backup", "--stdin", "--stdin-filename", FILE, "--tag", TAG, "--tag", pt["id"], "--json"],
              input=json.dumps(pt, indent=1), env=env, timeout=900)
    import services
    return services._snapshot_id(r.stdout)


def make_point(p, ctx, env: dict, res: dict, extra: dict, done: dict, failed: list[dict], images: dict) -> dict:
    pt = point(p, ctx, env, res, extra, done, failed, images)
    pt["_snapshot"] = store_point(p, env, pt)
    _keep(p, ctx, pt)
    return pt


def snapshots_of(pt: dict) -> set[str]:
    """Every snapshot a recovery point needs."""
    out = {(pt.get("files") or {}).get("snapshot"), (pt.get("images") or {}).get("snapshot"), pt.get("_snapshot")}
    for s in (pt.get("services") or {}).values():
        out |= set(s.get("snapshots") or [])
    return {x for x in out if x}


# ------------------------------------------------------------------------------------------ images built on this server
def _registry_root(p, ctx) -> Path | None:
    """The local registry's storage on this server's disk (its volume carries its container's name)."""
    import imagegc
    import standalone
    name = standalone.registry_name(p, ctx.p)
    if name not in standalone.REGISTRY_NAMES:
        return None
    r = p.run(["docker", "volume", "inspect", name], check=False)
    if r.returncode != 0:
        return None
    return Path(json.loads(r.stdout)[0]["Mountpoint"]) / imagegc.BASE.removeprefix("/var/lib/registry/")


def _blob(root: Path, digest: str) -> Path:
    h = digest.split(":", 1)[1]
    return root / "blobs" / "sha256" / h[:2] / h / "data"


def image_files(root: Path, repo: str, digest: str) -> list[Path]:
    """The registry's files behind one image: its manifest, what that names (an index: its manifests too), and the
    links that say the repository has them. An index's manifests that were never pushed are passed over."""
    import imagegc
    out, todo, seen = [], [digest], set()
    base = root / "repositories" / repo
    while todo:
        d = todo.pop()
        if d in seen or not imagegc.DIGEST_RE.match(str(d)):
            continue
        seen.add(d)
        blob, link = _blob(root, d), base / "_manifests" / "revisions" / "sha256" / d.split(":")[1] / "link"
        if d != digest and not link.is_file():
            continue
        man = safefs.load_json(blob, limit=8 << 20)
        out += [blob, link]
        todo += [m.get("digest") for m in man.get("manifests") or [] if isinstance(m, dict)]
        for layer in [man.get("config"), *(man.get("layers") or [])]:
            ld = (layer or {}).get("digest")
            if ld and imagegc.DIGEST_RE.match(str(ld)) and ld not in seen:
                seen.add(ld)
                f = _blob(root, ld)
                if not f.is_file():
                    raise FileNotFoundError(f"layer {ld[:19]} of {repo}")
                out += [f, base / "_layers" / "sha256" / ld.split(":")[1] / "link"]
    return out


def needed_images(p, ctx) -> dict[tuple[str, str], list[str]]:
    """{(repository, digest): ["APP/ENV RELEASE", ...]} of this server's own registry: the releases that serve and the ones before them."""
    import imagegc
    want: dict[tuple[str, str], list[str]] = {}
    for app, e in p.all_active(ctx):
        act = ctx.active(app, e) or {}
        for rid in (act.get("release"), act.get("previous")):
            spec = p.stored_spec(ctx, app, e, rid) if rid else None
            for repo, _tag, digest in imagegc.refs_in("\n".join(imagegc.images_of(spec or {}))):
                if digest:
                    want.setdefault((repo, digest), []).append(f"{app}/{e} {rid[:12]}")
    return want


def with_image(p, ctx, ref: str) -> dict | None:
    """The newest recovery point that has this image of this server's own registry (REPOSITORY@DIGEST)."""
    return next((pt for pt in points(p, ctx) if (im := pt.get("images") or {}).get("snapshot") and ref in (im.get("images") or [])), None)


def store_images(p, ctx, env: dict) -> dict:
    """The images this server built, for the releases that serve and the ones before them. No other place has them:
    without them a new machine has to build every app again before it serves, and has nothing to roll back to."""
    if not ctx.p.get("backup_images", True):
        return {"off": True}
    root, want = _registry_root(p, ctx), needed_images(p, ctx)
    if not want:
        return {}
    files, have, absent = set(), [], []
    for (repo, digest), who in sorted(want.items()):
        try:
            files |= set(image_files(root, repo, digest)) if root else set()
            (have if root else absent).append(f"{repo}@{digest}")
        except (OSError, ValueError) as e:
            absent.append(f"{repo}@{digest}")
            p.log("warn", "image not in the backup", image=f"{repo}@{digest[:19]}", release=who[0], error=str(e)[:200])
    out = {"images": have, **({"absent": absent} if absent else {})}
    if files:
        r = p.run(["restic", "backup", "--json", "--tag", IMAGES_TAG, "--files-from-verbatim", "-"],
                  input="".join(f"{f}\n" for f in sorted(files)), env=env, timeout=7200)
        import services
        out.update(snapshot=services._snapshot_id(r.stdout), root=str(root))
    return out


# ------------------------------------------------------------------------------------------------- the restore test
VOLUME = r"/volumes/[A-Za-z0-9][A-Za-z0-9_.-]*/_data"
ID_RANGE = r"/\d+\.\d+"                                 # Docker's directory for the user ids of this server: …/docker/100000.100000


def foreign_paths(p, ctx, paths: list, point: dict | None = None) -> list[str]:
    """The paths of a snapshot that `pctl backup run` never backs up (backuprun.paths): anything but the state
    directory and its ledger, /etc/paas, a local origin of the desired state, a Docker volume's data directory and a granted host
    directory. Anyone holding the repository's password can write a snapshot of any path (restic --stdin-filename
    names it): one holding /etc/cron.d/x, restored "latest" onto a new machine as the recovery kit's steps said,
    puts there what cron then runs as root.

    point: the recovery point that names this snapshot. When the backup ran, a directory can have been granted that is
    not any more, the desired state have been here, and Docker's directory have had another name: on another server it
    has. What root's own ledger says of that is so. One that came from the repository is believed about volumes, which
    are restored by their names, and about whatever is not the system's own directory."""
    import jobs
    import releasespec
    point = point or {}
    said = [x for x in (point.get("files") or {}).get("paths") or [] if isinstance(x, str)]
    if point.get("adopted"):                           # v 0: no point at all, the snapshot's own list (hostrestore._before_points)
        said = [x for x in said if re.fullmatch(r"(?:/[^/\x00]+)+" + VOLUME, x) or (point.get("v") and releasespec.may_be_given(x))]
    ok = {str(ctx.state), str(jobs.mirror_dir(ctx)), "/etc/paas", *p.host_dir_paths(ctx), *said}
    origin = str(ctx.p.get("repo_url") or "")
    if origin.startswith("/"):
        ok.add(origin)
    try:
        droot = (p.run(["docker", "info", "-f", "{{.DockerRootDir}}"], check=False, timeout=30).stdout or "").strip()
    except (OSError, p.PctlError, subprocess.TimeoutExpired):
        droot = ""
    here = re.sub(ID_RANGE + r"\Z", "", droot) if droot.startswith("/") else "/var/lib/docker"
    vol = re.compile(re.escape(here) + f"(?:{ID_RANGE})?{VOLUME}")
    return [str(x)[:200] for x in paths
            if not (isinstance(x, str) and os.path.normpath(x) == x and (x in ok or vol.fullmatch(x)))]


def restore_test(p, ctx) -> dict:
    """Restore the newest snapshot into a private directory and check every file of the manifest made with it.

    0.21.0 checked the restored files against the manifest in the live state tree, which the broker can write and
    which changes with every backup: an empty or rewritten manifest made this report a proven restore that checked
    nothing. The manifest is now the one inside the snapshot, and it counts only when its SHA-256 equals the
    digest root put on the snapshot as a tag when it wrote the manifest; its paths must lie in the snapshot's
    volume paths. A snapshot without that tag (made before this version) is reported as not verified.

    0.26: a file that was written while the backup read it differs from the manifest and always will: it is
    counted as in motion, by the recovery point's own list, and is no failure. A SQLite file has a consistent copy
    in the snapshot, and that copy is checked instead. 0.27: granted directories are in the manifest too, and what the
    manifest had no room for is counted (not_compared): it is in the snapshot, and this test says nothing about it."""
    import backuprun
    import jobs
    import sqlitecopy
    env = p.backup_env(ctx)
    mrel = str(ctx.state / "backup" / "manifest.json")
    r = p.run(["restic", "snapshots", "--json", "--tag", "paas", "--latest", "1", "--no-lock"], env=env, timeout=300)
    snaps = clock.newest_first(json.loads(r.stdout or "[]"), lambda s: s.get("time"))
    if not snaps:
        raise p.PctlError("no snapshot to test: pctl backup run")
    snap = snaps[0]
    want = [t[len(p.MANIFEST_TAG):] for t in snap.get("tags") or [] if t.startswith(p.MANIFEST_TAG)]
    roots = [x for x in snap.get("paths") or [] if x not in (str(ctx.state), str(jobs.mirror_dir(ctx)), "/etc/paas")]     # the apps' files
    bad, invalid, checked, why = [], [], 0, None
    pt = next((x for x in points(p, ctx) if (x.get("files") or {}).get("snapshot") == snap["id"]), {})
    foreign = foreign_paths(p, ctx, snap.get("paths") or [], pt)
    part = pt.get("files") or {}
    lite = {x["path"]: x["copy"] for x in part.get("sqlite") or []}
    motion, sqlite_bad = set(part.get("in_motion") or []), []
    with tempfile.TemporaryDirectory(prefix="paas-restore-") as tmp:
        p.run(["restic", "restore", snap["id"], "--sparse", "--target", tmp], env=env, timeout=7200)
        sp = Path(tmp + mrel)
        restored_manifest_ok = sp.is_file() and not sp.is_symlink()
        manifest = None
        if len(want) != 1:
            why = "this snapshot carries no manifest digest (made before this version): the next backup run does"
        elif not restored_manifest_ok:
            why = "the snapshot holds no manifest"
        else:
            try:
                raw = safefs.read_bounded(sp)
            except (OSError, safefs.Unreadable) as e:
                raw, why = None, f"the restored manifest cannot be read: {e}"
            if raw is not None and hashlib.sha256(raw).hexdigest() != want[0]:
                why = "the manifest in the snapshot is not the one root wrote for it (changed while the backup ran)"
            elif raw is not None:
                try:
                    manifest = json.loads(raw)
                except (ValueError, RecursionError):
                    why = "the restored manifest is not JSON"
                if manifest is not None and not isinstance(manifest, dict):
                    manifest, why = None, "the restored manifest is not a map of files"
        for path, digest in (manifest or {}).items():
            inside = (isinstance(path, str) and path.startswith("/") and os.path.normpath(path) == path
                      and any(path.startswith(r.rstrip("/") + "/") for r in roots))
            if not inside or not isinstance(digest, str):
                invalid.append(str(path)[:200])
                continue
            checked += 1
            if path not in motion and backuprun.safe_digest(None, tmp + path) != digest:
                bad.append(path)
        for path, copy in lite.items():
            if (wrong := sqlitecopy.check(Path(tmp + copy))):
                sqlite_bad.append(f"{path}: {str(wrong[0])[:120]}")
    verified = manifest is not None and not invalid and not foreign
    if foreign:
        why = (f"the snapshot holds paths pctl backup run does not back up ({', '.join(foreign[:3])[:300]}): it was "
               "not made by this platform's backup; do not restore it")
    if invalid and why is None:
        why = f"{len(invalid)} manifest entries lie outside the snapshot's volumes"
    res = {"snapshot": snap.get("short_id") or snap["id"][:8], "checked": checked, "mismatched": len(bad),
           "manifest_restored": restored_manifest_ok, "manifest_verified": verified, "ok": verified and not bad and not sqlite_bad,
           **({"point": pt["id"]} if pt else {}), **({"in_motion": len(motion)} if motion else {}),
           **({"not_compared": sum(part["not_compared"].values())} if part.get("not_compared") else {}),
           **({"sqlite_checked": len(lite), "sqlite_damaged": sqlite_bad} if lite else {})}
    if foreign:
        res["foreign_paths"] = foreign[:20]
    if why:
        res["why"] = why
    ctx.event("backup.restore_test", **res)
    p.backup_note(ctx, "restore_test", ok=res["ok"], checked=res["checked"], mismatched=res["mismatched"],
                manifest_verified=verified, **({"point": pt["id"]} if pt else {}))
    if not res["ok"]:
        ctx.event("backup.failed", stage="restore-test", mismatched=bad[:5], why=why or "; ".join(sqlite_bad[:3]) or None)
    return res


# -------------------------------------------------------------------------------------------------- the weekly proof
def _old(p, ts) -> bool:
    age = clock.age_h(ts, p.now()) if ts else None
    return age is None or age > (PROOF_DAYS - 1) * 24


def prove(p, ctx, who: str = "timer", everything: bool = False) -> dict:
    """The restore test and a drill of every service whose last proof is a week old, the oldest first. What does not
    fit in the memory or on the disk now is said and tried again next time (paas-proof.timer)."""
    import services
    import shutil
    out: dict = {"proved": [], "failed": [], "skipped": {}}
    if not Path(ctx.p["backup_env"]).exists():
        return {**out, "skipped": {"all": "backups are not configured"}}
    rec = p.backup_record(ctx)
    last = rec.get("run") or {}
    if everything or _old(p, (rec.get("restore_test") or {}).get("ts")) or not (rec.get("restore_test") or {}).get("ok"):
        need = int(last.get("bytes") or 0)
        free = shutil.disk_usage(tempfile.gettempdir()).free
        if not last.get("snapshot"):
            out["skipped"]["files"] = "no backup yet"
        elif need * 1.2 > free * 0.8:
            out["skipped"]["files"] = f"the restored files need {p.fmt_bytes(need)}, {p.fmt_bytes(free)} are free"
        else:
            try:
                with p.locked(ctx, "backup"):
                    good = restore_test(p, ctx)["ok"]
                (out["proved"] if good else out["failed"]).append("files")
            except Exception as e:  # noqa: BLE001 - one part must not stop the others; the unit fails at the end
                out["failed"].append(f"files: {p.redact(str(e))[:200]}")
    due = [s for s in services.all_services(ctx) if not s.get("stopped") and services.last_backup_manifest(ctx, s["name"])
           and (everything or _old(p, (s.get("last_drill") or {}).get("ts")) or not (s.get("last_drill") or {}).get("ok"))]
    for s in sorted(due, key=lambda s: str((s.get("last_drill") or {}).get("ts") or "")):
        no = services.drill_room(p, ctx, s)
        if no:
            out["skipped"][s["name"]] = no
            continue
        try:
            with p.locked(ctx, f"service-{s['name']}"):
                good = services.drill(p, ctx, s["name"], who=who)["ok"]
            (out["proved"] if good else out["failed"]).append(s["name"])
        except Exception as e:  # noqa: BLE001 - as above
            out["failed"].append(f"{s['name']}: {p.redact(str(e))[:200]}")
    # what failed last time and did not fit this time has not become restorable
    out["failed"] += [x for x in (rec.get("proof") or {}).get("failed") or [] if str(x).partition(": ")[0] in out["skipped"]]
    ctx.event("recovery.proof", **{k: v for k, v in out.items() if v}, by=who)
    p.backup_note(ctx, "proof", ok=not out["failed"], **out)
    return out


DRILL_FIELDS = {"ok": bool, "check_read_data": str, "snapshot": str, "restored_files": int, "manifest_checked": int,
                "manifest_mismatched": int, "sqlite_checked": int, "sqlite_damaged": int, "services_restored": int,
                "services_failed": int, "state_repo_commits": int, "secrets_decrypted": int, "secrets_failed": int,
                "seconds": int, "source": str, "machine": str}


def note_whole(p, ctx, ok: bool, point, seconds, failed: int = 0) -> dict:
    """A whole server put back on another machine: noted on the old one from the result it is given, on the new one by itself."""
    rec = {"ok": ok, "source": WHOLE, "services_failed": failed}
    if isinstance(point, str) and ID_RE.fullmatch(point):
        rec["snapshot"] = point
    if isinstance(seconds, (int, float)) and not isinstance(seconds, bool):
        rec["seconds"] = int(seconds)
    p.backup_note(ctx, "drill", **rec)
    return rec


def note_drill(p, ctx, src: Path) -> dict:
    """The result of a restore drill on another machine, into root's record of the backups. Only fields it knows, of the
    type they have: the file comes from that machine (the drill script wrote a file nobody read any more)."""
    try:
        got = safefs.load_json(src, limit=64 << 10)
    except (OSError, ValueError) as e:
        raise p.PctlError(f"{src} cannot be read as JSON: {e}") from None
    if isinstance(got, dict) and "restored" in got:      # `pctl --json recovery restore --yes` on the other machine
        failed = got.get("services_failed")
        rec = note_whole(p, ctx, got.get("ok") is True and got["restored"] == "complete" and not failed, got.get("point"), got.get("seconds"),
                         len(failed) if isinstance(failed, dict) else 0)
        ctx.event("recovery.drill" if rec["ok"] else "recovery.drill_failed", **rec)
        return rec
    rec = {k: got[k] for k, t in DRILL_FIELDS.items() if isinstance(got, dict) and isinstance(got.get(k), t)
           and (t is bool or not isinstance(got[k], bool))}
    if "ok" not in rec:
        raise p.PctlError(f"{src} holds no drill result: \"ok\" is missing")
    bad = [k for k in ("manifest_mismatched", "sqlite_damaged", "services_failed", "secrets_failed") if rec.get(k)]
    if rec["ok"] and (bad or not rec.get("manifest_checked") or rec.get("check_read_data") != "ok"):
        raise p.PctlError(f"{src} says ok, and its own numbers do not ({', '.join(bad) or 'nothing was checked'})")
    rec = {k: v[:200] if isinstance(v, str) else v for k, v in rec.items()}
    p.backup_note(ctx, "drill", **rec)
    ctx.event("recovery.drill" if rec["ok"] else "recovery.drill_failed", **rec)
    return rec


# ----------------------------------------------------------------------------------------------------- the overview
def overview(p, ctx) -> dict:
    """If this server disappeared now, what could be recovered, from what, and what is missing?
    Four levels, each judged only from verified facts."""
    bk, go = p.backup_status(ctx), p.gitops_status(ctx)
    tgt = bk.get("target") or {}
    off, kit, drill = tgt.get("where") == "off-server", bk.get("keys_escrowed"), bk.get("last_drill") or {}
    copy = bk.get("offsite_copy")          # the daily package (repository + kit + platform source) delivered off this host
    away = off or bool(copy)
    never = None if bk.get("last_complete") or copy else "a complete backup: none was made yet"
    practised = bool(drill.get("ok")) and drill.get("source") == WHOLE      # a whole server came back on another machine: every level did
    import datasafety
    safe = bk.get("safety") or datasafety.judge(bk)
    snaps = p.cached(ctx, "snapshots", 300, lambda: p._snapshots(ctx))
    import services
    dbs = len(services.all_services(ctx))
    levels = [
        {"id": "config", "name": "Platform configuration", "what": "/etc/paas (without keys), platform state, routes, release history",
         "from": f"restic snapshots ({tgt.get('where', 'unknown')}) + recovery kit" if tgt else None, "ok": bool(kit and bk.get("last_complete")),
         "proven": bool(drill.get("ok")), "missing": never if kit else "a recovery kit (the backup keys)"},
        {"id": "repository", "name": "Desired state (GitOps repository)", "what": "apps, environments, encrypted secrets, history",
         "from": "its Git host" if go["repo"]["kind"] == "remote" else f"local repository, {'included in the backups' if tgt else 'on this server only'}",
         "ok": go["repo"]["kind"] == "remote" or bool(bk.get("last_complete")), "proven": practised or bool(drill.get("state_repo_commits")),
         "missing": None if go["repo"]["kind"] == "remote" else never if away else
         "an off-server copy: a state repository at a Git host, or off-server backups"},
        {"id": "data", "name": "Application data", "what": f"{bk.get('protected_volumes', 0)} volume{'' if bk.get('protected_volumes', 0) == 1 else 's'} and {dbs} database{'' if dbs == 1 else 's'} in the backups; a database at another provider is restored there",
         "from": "restic snapshots + SHA-256 manifest" if tgt else None, "ok": bool(bk.get("last_complete")), "proven": practised or bool(drill.get("manifest_checked")),
         "missing": never if away else "a backup: none is configured" if safe["level"] == "none" else "backups that leave this server"},
        {"id": "full", "name": "Complete infrastructure", "what": "a new machine: install, then pctl recovery restore --kit",
         "from": "platform bundle + recovery kit + off-server backups", "ok": bool(away and kit), "proven": practised,
         "missing": " + ".join(x for x in ("off-server backups" if not away else "", "recovery kit" if not kit else "",
                                            "a drill on a second machine (docs/runbooks/disaster-recovery.md)" if not practised else "") if x) or None},
    ]
    vs = {}
    try:
        import vault
        vs = vault.status(ctx)
    except Exception as e:  # noqa: BLE001 - an experimental copy: the rest of the overview does not depend on it
        p.log("warn", "vault status not known", error=p.redact(str(e))[:200])
    vault_ok = bool(vs.get("fresh") and vs.get("include_kit"))
    verdict = (safe["said"] if off and kit or safe["level"] in ("none", "never") and not vault_ok else
               (f"Yes, from the daily encrypted copy in your {copy['where']} (last {copy['at'][:16].replace('T', ' ')} UTC): repository, "
                "recovery kit and platform source, opened only by your age key. A restore from it has not been proven yet, and "
                "durable storage (R2, B2, S3 or SFTP) would not depend on one chat account") if copy and not off else
               ("Partly: an experimental Telegram vault copy" + (" (recovery proven)" if vs.get("last_proof") else " (recovery not proven yet)")
                + "; durable off-server storage (R2, B2, S3 or SFTP) is still missing") if vault_ok and not off else
               safe["said"])
    if copy:
        levels.append({"id": "offsite", "name": f"Daily encrypted copy ({copy['where']})", "what": "the checked restic repository, the "
                       "recovery kit and the platform source, encrypted to your own age key", "from": "your Telegram (sent by the "
                       "Relay's linked account), or a Telegram Desktop export", "ok": True, "proven": False,
                       "missing": "a restore test with your age key (docs/vault.md, Offline recovery package)"})
    if vs.get("configured"):
        levels.append({"id": "vault", "name": "Experimental vault copy (Telegram)", "what": "the restic repository and the recovery kit, "
                       "encrypted to your own keys", "from": "your private channel, or a Telegram Desktop export",
                       "ok": bool(vs.get("fresh")), "proven": bool(vs.get("last_proof")),
                       "missing": None if vs.get("fresh") else "a fresh push (pctl vault push)"})
    return {"verdict": verdict, "survives_host_loss": bool(off and kit) or bool(copy), "levels": levels, "backup": bk, "snapshots": snaps,
            "vault": vs or None, "safety": safe}
