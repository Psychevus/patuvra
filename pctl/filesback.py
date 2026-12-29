"""`pctl recovery files`: what an app kept in a volume, or in a directory it was given, out of a backup into a new directory,
to look at and to copy from. Never over what the app has now: that is still being written.

    held(pt)                              {name: its path in the snapshot} of the apps' files a recovery point has
    listed(p, ctx, since)                 the newest point (or the one `since` begins) and what it holds
    take(p, ctx, name, to, since, who)    one of them as it was then: its SQLite files whole, its owners those of this server
    put_back(p, ctx, name, since, who)    a volume that is gone, in its place again
    make_new(p, ctx, name, who)           an empty one in its place, for a person who says so

By hand this was `restic restore ID --include THE_VOLUME'S_PATH`. Docker names its directory after the ids it gives the containers,
so on a server that was restored from its backups the path of today is in no snapshot of before: restic restored "0 files" and
ended with 0. And a SQLite file came as it was read while the app wrote it, which for a busy one is no database."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import secrets
import shutil
from pathlib import Path

import bringback
import clock
import hostrestore
import lostdata
import making
import newvolumes
import recovery
import resticcmd
import services
import sqlitecopy
import succession
from words import plural

VOLUME = re.compile(r"(?:/[^/\x00]+)+/volumes/([A-Za-z0-9][A-Za-z0-9_.-]*)/_data")
IDS = re.compile(r"/(\d+)\.\d+/volumes/[^/]+/_data")          # Docker's directory for a range of ids: its first one
OF_A_SERVICE = re.compile(r"paas-svc-(.+)-data")
NAMED = 12
JOURNALS = ("", "-wal", "-shm", "-journal")
FILLING, PLACING = "putback", "putback-end"
BY_HAND = 'docs/runbooks/backup-restore.md, "One volume"'


def held(pt: dict) -> dict[str, str]:
    files, out = pt.get("files") or {}, {}
    for x in files.get("paths") or []:
        if (m := VOLUME.fullmatch(str(x))):
            if not OF_A_SERVICE.fullmatch(m[1]):
                out[m[1]] = x
        elif x in (files.get("host_dirs") or []):
            out[x] = x
    return out


def _points(p, ctx, since: str | None):
    """(recovery point, restic's environment), the newest first: those this server wrote down, then the snapshots of the
    files that no point names, which are of the time before there were points (0.26)."""
    def meant(pt: dict) -> bool:
        return bool((pt.get("files") or {}).get("snapshot")) and (not since or any(str(pt[k]).startswith(since) for k in ("id", "ts")))
    own = recovery.points(p, ctx)
    for pt in own:
        if meant(pt):
            yield pt, services.stored_in(p, ctx, pt)
    known, given = {(pt.get("files") or {}).get("snapshot") for pt in own}, p.host_dir_paths(ctx)
    for env in hostrestore.months(p, ctx):
        r = p.run(["restic", "snapshots", "--json", "--tag", "paas", "--no-lock"], env=env, check=False, timeout=300)
        for s in clock.newest_first(json.loads(r.stdout or "[]") if r.returncode == 0 else [], lambda s: s.get("time")):
            paths = [x for x in s.get("paths") or [] if isinstance(x, str)]
            ids = next((int(m[1]) for x in paths if (m := IDS.search(x))), None)
            pt = {"id": f"snapshot-{s['id'][:8]}", "ts": clock.utc(s.get("time")), "remap_base": ids,
                  "files": {"snapshot": s["id"], "paths": paths, "host_dirs": [x for x in paths if x in given]}}
            if s["id"] not in known and meant(pt):
                yield pt, env


def listed(p, ctx, since: str | None) -> dict:
    """What the newest one has, and what only those before it have, back to one that is whole: a night on which a volume was not on this
    server is not the last word on it."""
    first, have = None, {}
    for pt, _env in _points(p, ctx, since):
        first = first or pt
        have = {**dict.fromkeys(held(pt), pt["id"]), **have}
        if since or pt.get("status") != "partial":
            break
    if first is None:
        raise p.PctlError(f"no backup {since!r}: pctl recovery list" if since else "no backup yet: pctl backup run makes one")
    older = {x: have[x] for x in sorted(have) if have[x] != first["id"]}
    return {"point": first["id"], "from": first["ts"], "files_of": sorted(have), **({"older": older} if older else {})}


def _named(p, name: str) -> str:
    parts = name.rstrip("/").split("/")
    name = p.vol_name(*parts) if len(parts) == 3 and all(parts) else name.rstrip("/")         # APP/ENV/VOLUME, as in paas.toml
    if (m := OF_A_SERVICE.fullmatch(name)):
        raise p.PctlError(f"{name} is a database's, and its backup is a dump", hint=f"pctl service restore {m[1]}")
    return name


def _newest(p, ctx, name: str, since: str | None) -> tuple[dict, dict, str]:
    """(the recovery point that has it, restic's environment, its path there)."""
    seen: set[str] = set()
    for pt, env in _points(p, ctx, since):
        if name in (have := held(pt)):
            return pt, env, have[name]
        seen |= set(have)
    raise p.PctlError(f"no backup{f' of {since}' if since else ''} has {name}",
                      hint=f"there is: {', '.join(sorted(seen)[:NAMED])}" if seen else "pctl recovery list; [backup] volumes in paas.toml names "
                      "what of an app is backed up")


def _lite(pt: dict, src: str) -> dict:
    return {x["path"][len(src) + 1:]: x for x in pt["files"].get("sqlite") or [] if x["path"].startswith(src + "/")}


def _fits(p, env: dict, pt: dict, src: str, dst: Path, on: Path, hint: str) -> dict:
    said = p.run(["restic", "restore", f"{pt['files']['snapshot']}:{src}", "--target", str(dst), "--dry-run", "--json"], env=env, timeout=1800).stdout
    size = json.loads((said.strip().splitlines() or ["{}"])[-1])
    need = int(size.get("total_bytes") or 0) + sum(int(x.get("bytes") or 0) for x in _lite(pt, src).values())
    if need > (room := max(0, sqlitecopy.room(os.statvfs(on)))):
        raise p.PctlError(f"{p.fmt_bytes(need)} are needed, and {on} has room for {p.fmt_bytes(room)}", hint=hint)
    return {"files": size.get("total_files") or 0, "bytes": size.get("total_bytes") or 0}


def _into(p, ctx, env: dict, pt: dict, src: str, dst: Path, stage: Path) -> dict:
    """All of it, as it was then and with this server's ids. What is told of the files that are not whole."""
    lite, snap = _lite(pt, src), pt["files"]["snapshot"]
    resticcmd.put_tree(p, env, snap, src, str(dst), "--sparse")
    torn = _databases(p, env, snap, dst, lite, stage)
    succession.renumber(str(dst), {}, {}, succession.owner_shift(pt, ctx)["move"])
    whole = {rel + x for rel in lite if rel not in torn for x in JOURNALS}
    moving = [x[len(src) + 1:] for x in pt["files"].get("in_motion") or [] if x.startswith(src + "/")]
    as_read = {**{x: "written while the backup read it" for x in moving if x not in whole}, **torn}
    return {"sqlite": len(lite) - len(torn), **({"as_read": as_read} if as_read else {})}


def take(p, ctx, name: str, to: str, since: str | None, who: str) -> dict:
    name, place = _named(p, name), Path(to)
    if not place.is_absolute() or os.path.normpath(place) != str(place):
        raise p.PctlError("--to needs an absolute path: a new directory")
    if os.path.lexists(place):
        raise p.PctlError(f"{place} exists: the files go into a new directory, and from there to where you want them")
    if place.parent.is_symlink() or not place.parent.is_dir():
        raise p.PctlError(f"{place.parent} is not a directory (a link is refused)")
    pt, env, src = _newest(p, ctx, name, since)
    dst = place / (name if VOLUME.fullmatch(src) else Path(src).name)
    size = _fits(p, env, pt, src, dst, place.parent, "--to on another disk")
    os.mkdir(place, 0o700)                                     # an app's data: nobody else reads it here
    try:
        got = _into(p, ctx, env, pt, src, dst, place / f".{secrets.token_hex(8)}")
    except BaseException:
        shutil.rmtree(place, ignore_errors=True)
        raise
    ctx.event("recovery.files", point=pt["id"], name=name, to=str(dst), by=who)
    return {"name": name, "point": pt["id"], "from": pt["ts"], "to": str(dst), **size, **got, "next": _next(p, ctx, name, src, dst, place)}


def _of_an_app(p, name: str) -> tuple[str, str, str, str]:
    """(Docker's name of the volume, app, environment, its name in the app)."""
    name = _named(p, name)
    parts = name.split(".", 3)
    if len(parts) != 4 or parts[0] != "paas" or not VOLUME.fullmatch(f"/x/volumes/{name}/_data") or p.vol_name(*parts[1:]) != name:
        raise p.PctlError(f"{name} is not a volume of an app: APP/ENV/VOLUME, as in its paas.toml",
                          hint="a directory that an app was given, or a file: pctl recovery files NAME --to /a/new/directory")
    return name, *parts[1:]


def _mountpoint(p, name: str) -> Path | None:
    r = p.run(["docker", "volume", "inspect", "-f", "{{.Mountpoint}}", name], check=False)
    if r.returncode == 0:
        return Path(r.stdout.strip())
    if "no such volume" not in (r.stderr or "").lower():
        raise p.PctlError(f"Docker does not say whether {name} is here: {p.redact(r.stderr or '').strip()[-200:]}")
    return None


def _nothing_there(p, name: str) -> None:
    """Nothing that an app has now is written over."""
    if not (at := _mountpoint(p, name)):
        return
    used = p.run(["docker", "ps", "-aq", "--filter", f"volume={name}"]).stdout.split()
    if used or os.listdir(at):
        raise p.PctlError(f"{name} is here, and {'a container has it' if used else 'there are files in it'}: nothing is written over",
                          hint=f"pctl recovery files {name} --to /a/new/directory, and from there by hand ({BY_HAND})")


def put_back(p, ctx, name: str, since: str | None, who: str) -> dict:
    """Filled under another name, which may take an hour and keeps nobody waiting; it gets its own when all of it is there, in one step. An
    app never starts on half of it, and a run that is cut off leaves nothing behind (making.py)."""
    name, app, env, vol = _of_an_app(p, name)
    lostdata.not_on_another_disk(p, ctx, name)
    _nothing_there(p, name)
    pt, renv, src = _newest(p, ctx, name, since)
    aside = f"paas-putback-{hashlib.sha256(name.encode()).hexdigest()[:16]}"
    with p.locked(ctx, FILLING):
        making.begin(p, ctx, FILLING, name, FILLING, volumes=[aside])
        try:
            p.run(["docker", "volume", "create", "--label", f"paas.app={app}", "--label", f"paas.env={env}", aside])
            at = _mountpoint(p, aside)
            size = _fits(p, renv, pt, src, at, at, "make room there first: pctl capacity")
            got = _into(p, ctx, renv, pt, src, at, at.parent / f".{secrets.token_hex(8)}")
            making.settle(p)
            with p.locked(ctx):
                _place(p, ctx, name, at, succession.labels_of(name, pt))
        finally:
            with contextlib.suppress(making.Stays):            # it stays written down, and the next reconcile takes it away
                making.undo(p, ctx, FILLING, name)
    ctx.event("recovery.volume_back", app=app, env=env, volume=vol, point=pt["id"], by=who)
    then = bringback.look_now(p, f"{app}/{env}") if ctx.active(app, env) else f"nothing serves in {app}/{env} now: its next deploy finds the volume there"
    return {"name": name, "point": pt["id"], "from": pt["ts"], "volume": f"{app}/{env}/{vol}", **size, **got, "next": [then]}


def _place(p, ctx, name: str, filled: Path, labels: dict) -> None:
    """From the moment its files are there it is the app's, which may write to it before the next line of this runs: a run that is cut off
    takes nothing away that has files in it."""
    _nothing_there(p, name)                                    # it took a while: somebody may have made one since
    making.begin(p, ctx, PLACING, name, "pctl", while_empty=[name])
    try:
        p.ensure_volume(name, labels)
        os.rename(filled, _mountpoint(p, name))                # with its owner and mode, over the empty directory of the new one
        making.settle(p)
    except BaseException:
        with contextlib.suppress(making.Stays):
            making.undo(p, ctx, PLACING, name)
        raise
    making.done(ctx, newvolumes.NOTE, name)                    # it has its owner
    making.done(ctx, PLACING, name)


def make_new(p, ctx, name: str, who: str) -> dict:
    """What was in it is not needed, or in no backup. Only for what serves: a deploy makes what a new environment needs."""
    name, app, env, vol = _of_an_app(p, name)
    lostdata.not_on_another_disk(p, ctx, name)
    with p.locked(ctx):
        spec = p.stored_spec(ctx, app, env, (ctx.active(app, env) or {}).get("release", "-")) or {}
        if vol not in ((spec.get("compose") or {}).get("volumes") or {}):
            raise p.PctlError(f"nothing that serves in {app}/{env} has a volume {vol}", hint="pctl status")
        if _mountpoint(p, name):
            raise p.PctlError(f"{name} is here: nothing was done")
        mine = {"paas.app": app, "paas.env": env}
        newvolumes.made(p, ctx, name)
        p.ensure_volume(name, {**mine, "paas.backup": str(vol in ((spec.get("meta") or {}).get("backup_volumes") or [])).lower()})
        with contextlib.suppress(p.PctlError):                 # its image is not here: it gets its owner with the next deploy
            newvolumes.fill(p, ctx, spec, {vol: name}, mine)
            making.done(ctx, newvolumes.NOTE, name)
    ctx.event("recovery.volume_new", app=app, env=env, volume=vol, by=who)
    return {"name": name, "volume": f"{app}/{env}/{vol}", "new": True, "next": [bringback.look_now(p, f"{app}/{env}")]}


def _databases(p, env: dict, snap: str, dst: Path, lite: dict, stage: Path) -> dict:
    """Each SQLite file from the copy SQLite made of it for this backup; {path: why it could not take the plain one's place}."""
    torn, by_run = {}, {}
    for x in lite.values():
        by_run.setdefault(str(Path(x["copy"]).parents[1]), []).append(Path(x["copy"]).parent.name)
    for folder, names in by_run.items():
        p.run(["restic", "restore", f"{snap}:{folder}", "--target", str(stage), *[a for n in names for a in ("--include", f"/{n}")]], env=env, timeout=3600)
    for rel, x in lite.items():
        try:
            with contextlib.suppress(FileNotFoundError):       # its directory went before the files were read
                sqlitecopy.put_back(stage / Path(x["copy"]).parent.name / Path(x["copy"]).name, dst, rel)
        except OSError as e:
            torn[rel] = str(e)[:300]
    sqlitecopy.discard(stage)
    return torn


def _next(p, ctx, name: str, src: str, dst: Path, place: Path) -> list[str]:
    """How one file goes back, and how all of it does."""
    if VOLUME.fullmatch(src):
        r = p.run(["docker", "volume", "inspect", "-f", "{{.Mountpoint}}", name], check=False)
        live = r.stdout.strip() if r.returncode == 0 else ""
        users = p.run(["docker", "ps", "--filter", f"volume={name}", "--format", "{{.Names}}"], check=False).stdout.split()
    else:
        live = src if os.path.isdir(src) else ""
        given = [g for d in (ctx.conf.get("host_dirs") or {}).values() if isinstance(d, dict) and d.get("path") == src for g in d.get("grants") or []]
        users = [n for g in given for app, _, env in [str(g).rsplit(":", 1)[0].partition("/")]
                 for n in p.run(["docker", "ps", "--filter", f"label=paas.app={app}", "--filter", f"label=paas.env={env}", "--format", "{{.Names}}"],
                                check=False).stdout.split()]
    done = f"rm -r {place}   when you are done: it is a copy of the app's data"
    if not live:
        return [f"{name} is not on this server now; to have all of it there again: pctl recovery files {name} --put-back" if VOLUME.fullmatch(src) else
                f"{src} is not on this server now: make it first, then copy", done]
    stop = f"docker stop {' '.join(users)}" if users else "the app is not running"
    return [f"one file that the app does not write: cp -a {dst}/FILE {live}/FILE",
            f"all of it, or a database: pctl automation pause watchdog --reason 'files of {name}'; {stop}; then the copy "
            "(docs/runbooks/backup-restore.md, \"One volume\"); " + (f"docker start {' '.join(users)}; " if users else "")
            + "pctl automation resume watchdog", done]


def said(res: dict, fmt_bytes) -> str:
    if "files_of" in res:
        old = res.get("older") or {}
        return "\n".join([f"recovery point {res['point']} of {res['from']} has the files of",
                          *([f"  {x}" for x in res["files_of"] if x not in old] or ["  no app"]),
                          *(["and it was made without these, which one before it has:", *[f"  {x}   {pid}" for x, pid in old.items()]] if old else []),
                          "", "pctl recovery files NAME --to /a/new/directory   (--from another point's id or time)"])
    if res.get("new"):
        return "\n".join([f"{res['volume']} is there again, new and empty", *[f"  {x}" for x in res["next"]]])
    out = [f"{res['name']} as it was at {res['from']} ({res['point']}): {plural(res['files'], 'file')}, {fmt_bytes(res['bytes'] or 0)}, in",
           f"  {res.get('to') or 'its own place'}"]
    if res["sqlite"]:
        out.append(f"{res['sqlite']} SQLite file{'s' if res['sqlite'] > 1 else ''} as SQLite copied it: whole")
    for x, why in list((res.get("as_read") or {}).items())[:NAMED]:
        out.append(f"maybe not whole: {x} ({why})")
    return "\n".join([*out, "", *[f"  {x}" for x in res["next"]]])
