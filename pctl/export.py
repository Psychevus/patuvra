"""One export of what this server keeps for its operator, in open formats (docs/export.md).

    pctl export --to DIR [--no-volumes] [--pause SECONDS | --no-pause]

DIR must not exist yet: it is made for root alone (0700) and every file in it is created fresh (O_EXCL, O_NOFOLLOW,
0600). Inside:

  README.md                      what each file is, how to read it, and where this server's data lives and goes
  manifest.json, manifest.mac    every file with its size and SHA-256; and that this server wrote the list
  state.bundle                   the desired-state repository as a git bundle: paas.toml files, age-encrypted secrets
  apps/APP/ENV/active.json       what runs now, and the release's spec.json as applied
  services/NAME/                 PostgreSQL: roles.sql, databases.sql and one plain-SQL dump for each database (DB.sql). MariaDB: users.sql and
                                 one dump for each database. Valkey: dump.rdb.
                                 Supabase: its dumps as plain SQL; its Storage files and functions are volumes
  volumes/VOLUME.tar             every volume the backups cover, as a tar
  directories/NAME.tar           the directories of this server that apps were given
  images/                        what was built on this server, as an OCI image layout
  server/NAME.tar                the platform's own state and settings, without the keys
  restore/                       which of these files belong together: with it `pctl recovery restore` puts a new server back from the export

What is not in it, on purpose: the keys. Secrets stay encrypted inside the state repository; the keys that open them
and the backups are in the recovery kit (`pctl recovery-kit`), which is made and kept apart.

The export is a copy taken while the apps run. Each database dump is consistent on its own (pg_dump's snapshot). The files of an app are of one
moment (standstill.py); where they could not be, README.md and manifest.json say so.

It is written by the code that makes the backups, into a repository of its own kind (openrepo.py), so that one way of dumping, of putting back and
of comparing is there for both."""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path

import deepwalk
import openrepo
import safefs

PAUSE_S = 10
STAGE = ".stage"
MANIFEST, MAC = "manifest.json", "manifest.mac"


class ExportError(Exception):
    pass


def _create(path: Path):
    """A new file below the export, never through a link and never over an existing one."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    return os.fdopen(fd, "wb")


def _mkdir(path: Path) -> None:
    os.mkdir(path, 0o700)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def environments(ctx) -> list[tuple[str, str]]:
    root = ctx.state / "apps"
    out = []
    for a in sorted(root.iterdir()) if root.is_dir() else []:
        if a.is_dir() and not a.is_symlink() and not a.name.startswith("."):
            out += [(a.name, e.name) for e in sorted(a.iterdir())
                    if e.is_dir() and not e.is_symlink() and (e / "active.json").is_file()]
    return out


# ------------------------------------------------------------------------------------------------------------ the files
def _mountpoint(p, name: str) -> str:
    return json.loads(p.run(["docker", "volume", "inspect", name]).stdout)[0]["Mountpoint"]


def _databases(p, real: str, stage: Path, still: bool = False) -> tuple[dict, set, list[dict]]:
    """The SQLite files below `real` as SQLite copies them: ({path below it: its copy}, the journals that are not needed with those, the ones it
    could not copy). still: nobody writes there, so that one which was cut off in a transaction can be brought to its end first."""
    import livecopy
    lite = livecopy.copy_all(p, [real], stage, **({"still": True} if still else {}))
    whole = {os.path.relpath(c["path"], real): c["copy"] for c in lite["copies"]}
    return whole, {rel + x for rel in whole for x in ("-wal", "-shm", "-journal")}, lite["failed"]


def _live_tar(p, real: str, dest: Path) -> list[str]:
    """What is below `real` as a tar while its app goes on writing: links as links (never followed), owners and modes kept, and a SQLite file as
    SQLite copies it, without its journals. Returns what is not whole in it."""
    import livecopy
    import sqlitecopy
    stage = dest.with_name(".sqlite")
    try:
        whole, beside, failed = _databases(p, real, stage)
        plain = {x["path"]: livecopy.state(x["path"]) for x in failed}
        with _create(dest) as f:
            odd = openrepo.pack(f, real, whole, beside)[2]
    finally:
        sqlitecopy.discard(stage)
    return odd + [f"{os.path.relpath(x['path'], real)}: written while it was read, and SQLite could not copy it: {x['error']}"
                  for x in failed if livecopy.state(x["path"]) != plain[x["path"]]]


def _quiet_tar(p, real: str, dest: Path) -> list[str] | None:
    """The same, where nothing is written meanwhile: then it is of one moment, and nothing has to be copied twice. None: something was."""
    import livecopy
    import sqlitecopy
    import standstill
    was = standstill.look(real)
    time.sleep(1)                                 # an app that writes all the time is seen here, before a large tar is made for nothing
    if standstill.look(real, settled=True) != was:
        return None
    stage, states = dest.with_name(".sqlite"), {rel: livecopy.state(os.path.join(real, rel)) for _, rel, _ in livecopy.find([real])}
    try:
        whole, beside, _ = _databases(p, real, stage)
        was = standstill.look(real)               # SQLite opened them: it may have made a journal beside one just now
        with _create(dest) as f:
            odd = openrepo.pack(f, real, whole, beside)[2]
    finally:
        sqlitecopy.discard(stage)
    if standstill.look(real, settled=True) == was and all(livecopy.state(os.path.join(real, rel)) == x for rel, x in states.items()):
        return odd
    dest.unlink()
    return None


def _tree_tars(p, ctx, dest: Path, trees: list[tuple[str, str]], pause_s: float) -> tuple[dict[str, dict], list[str]]:
    """({file of the export: {"at", "paused_s"} when it is of one moment, {"why"} when it is not}, what is not whole). `trees`: (directory, that
    file). What the same containers write is taken together."""
    import sqlitecopy
    import standstill
    said, odd = {}, []
    for group in standstill.groups(p, [real for real, _ in trees]):
        mine = [(real, rel) for real, rel in trees if real in group]
        at, busy = p.iso(), []
        for real, rel in mine:
            got = _quiet_tar(p, real, dest / rel)
            busy += [(real, rel)] if got is None else []
            odd += [f"{rel}: {x}" for x in got or []]
            said[rel] = {"at": at, "paused_s": 0}
        if not busy:
            continue
        for _real, rel in mine:                                          # one of them moved on: all of them are of the other moment
            with contextlib.suppress(FileNotFoundError):
                (dest / rel).unlink()
        odd = [x for x in odd if x.split(": ", 1)[0] not in {rel for _, rel in mine}]
        stage = dest / STAGE
        size, room = sum(_size(real) for real, _ in mine), sqlitecopy.room(os.statvfs(dest))
        if 2 * size > room:
            got = {"why": f"a second copy of it needs {p.fmt_bytes(size)} more room than there is"}
        else:
            _mkdir(stage)
            copies = [(real, str(stage / str(i))) for i, (real, _) in enumerate(mine)]
            for _, to in copies:
                os.mkdir(to, 0o700)
            got = standstill.take(p, ctx, copies, lambda group=group: standstill.writers(p, group), pause_s)
        try:
            for i, (real, rel) in enumerate(mine):
                said[rel] = got
                if "at" not in got:
                    odd += [f"{rel}: {x}" for x in _live_tar(p, real, dest / rel)]
                    continue
                whole, beside, _ = _databases(p, str(stage / str(i)), stage / "sqlite", still=True)
                with _create(dest / rel) as f:
                    odd += [f"{rel}: {x}" for x in openrepo.pack(f, str(stage / str(i)), whole, beside)[2]]
                shutil.rmtree(stage / str(i), ignore_errors=True)
        finally:
            shutil.rmtree(stage, ignore_errors=True)
    return said, odd


def _size(real: str) -> int:
    total = 0
    for _root, _, names, at in deepwalk.walk(real):
        for n in names:
            with contextlib.suppress(OSError):
                total += os.stat(n, dir_fd=at, follow_symlinks=False).st_blocks * 512
    return total


def estimate(p, ctx, volumes: bool) -> int:
    """Bytes the export may need: each running database's size on disk (a plain dump has no indexes, so it is
    usually smaller), the platform's own files, the files of the apps, and one copy more of the largest volume (standstill.py)."""
    import backuprun
    import services as sv
    total, largest = 0, 0
    for svc in sv.all_services(ctx):
        if svc.get("kind") in (*sv.DATABASES, "supabase") and not svc.get("stopped"):
            with contextlib.suppress(Exception):
                total += sv.database_bytes(p, svc)
    given = set(p.host_dir_paths(ctx))
    for x in backuprun.paths(p, ctx):
        if volumes or not ("/volumes/" in x or x in given):
            with contextlib.suppress(OSError):
                total, largest = total + (one := _size(x)), max(largest, one if "/volumes/" in x or x in given else 0)
    return total + largest


def _backups_line(p, ctx) -> str:
    st = p.backup_status(ctx)
    t = st.get("target") or {}
    if st.get("configured") and t:
        return (f"* Backups: encrypted (restic) to {t.get('provider') or 'a repository'} at "
                f"{t.get('endpoint') or '?'} ({t.get('where') or 'location not stated by the provider'}).")
    return "* Backups: none configured, so no copy leaves this server that way."


def _standby_line(p, ctx) -> str:
    import standby
    sb = standby.load_conf(ctx)
    if sb and sb.get("host"):
        return (f"* Warm standby: every database's WAL, the backed-up volumes, the directories apps were given, configuration and state are shipped "
                f"to {sb['host']} (docs/standby.md).")
    return "* Warm standby: not paired."


def _builds_line(p, ctx) -> str:
    import buildaway
    away = buildaway.conf(ctx)
    return (f"* Builds: images are built on {away['host']}, which gets the source of the apps for it (docs/remote-builds.md)." if away else
            "* Builds: this server gives none to another machine.")


def residency(p, ctx) -> list[str]:
    """Where this server's data lives and where copies of it go, from its own configuration. What cannot be found out is
    said to be unknown: "none" is a claim about people's data."""
    lines = [f"* Live data: on this server ({socket.gethostname()}): the state tree {ctx.state}, the configuration in "
             "/etc/paas, and Docker volumes. Nothing in this export came from anywhere else."]
    for name, line in (("Backups", _backups_line), ("Warm standby", _standby_line), ("Builds", _builds_line)):
        try:
            lines.append(line(p, ctx))
        except Exception as e:                   # noqa: BLE001
            lines.append(f"* {name}: not known, its settings could not be read ({p.redact(str(e))[:160]}).")
    lines.append("* Visitors reach the apps through this server's edge; the tunnel and the AI provider, when configured, "
                 "see traffic or questions, not this export (`pctl integrations list` names what is connected).")
    return lines


# ------------------------------------------------------------------------------------------------------- the list, and who wrote it
def _mac(identity: Path, body: bytes) -> str:
    """The list of files, under the key that opens this server's secrets. An export is not encrypted, and whoever had it in hand can write a list
    of their own: only the recovery kit shows whether this one is from the server the kit is from."""
    key = hashlib.sha256(b"export manifest\0" + safefs.read_bytes(identity)).digest()
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def check(top: Path, identity: Path | None, contents: bool = True) -> dict:
    """The manifest of an export that is as it was made: each file is there with its size (and its SHA-256: `contents`), there is no other, and the
    list is the one that the server with this `identity` (a recovery kit's, or this server's own) wrote. ExportError says what is not so."""
    try:
        with openrepo.opened(top, MANIFEST) as f:
            body = f.read()
        info = json.loads(body)
        listed = {str(x["path"]): (int(x["bytes"]), str(x["sha256"])) for x in info["files"]}
    except FileNotFoundError:
        raise ExportError(f"{top} is no export, or one that did not come to its end: {MANIFEST} is written last") from None
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise ExportError(f"{top / MANIFEST} cannot be read: {e}") from e
    if identity is not None:
        try:
            with openrepo.opened(top, MAC) as f:
                said = f.read(200).decode("ascii", "replace").strip()
            mine = _mac(identity, body)
        except FileNotFoundError as e:
            raise ExportError(f"who wrote its list cannot be told: {e.filename} is missing") from e
        if not hmac.compare_digest(said, mine):
            raise ExportError("its list was changed since it was made, or it is an export of another server than this recovery kit is from")
    there = {str(f.relative_to(top)): f for root, _, names in os.walk(top) for f in (Path(root) / n for n in names)}
    wrong = [f"{x} is missing" for x in sorted(set(listed) - set(there))] + \
            [f"{x} is not in its list" for x in sorted(set(there) - set(listed) - {MANIFEST, MAC})]
    for rel, (size, digest) in sorted(listed.items()):
        if rel in there and (there[rel].is_symlink() or there[rel].lstat().st_size != size or contents and _sha256(there[rel]) != digest):
            wrong.append(f"{rel} is not what was written")
    if wrong:
        raise ExportError(f"{len(wrong)} of {len(listed)} files are not as they were when it was made: {'; '.join(wrong[:5])}" + (" ..." if len(wrong) > 5 else ""))
    return info


# ------------------------------------------------------------------------------------------------------------------ the export
def _new(p, ctx, to: str, volumes: bool) -> Path:
    import backuprun
    dest = Path(to)
    if not dest.is_absolute():
        raise ExportError("--to needs an absolute path")
    parent = dest.parent
    if parent.is_symlink() or not parent.is_dir():
        raise ExportError(f"{parent} is not a directory (a link is refused)")
    real = os.path.realpath(parent)
    if inside := next((x for x in backuprun.paths(p, ctx) if (real + "/").startswith(os.path.realpath(x) + "/")), None):
        raise ExportError(f"{parent} is a part of what is exported ({inside}): choose a place outside of it")
    need = estimate(p, ctx, volumes)
    free = os.statvfs(parent).f_bavail * os.statvfs(parent).f_frsize
    if need * 1.1 > free:
        raise ExportError(f"{parent} has {free >> 20} MiB free; the export needs about {need >> 20} MiB "
                          "(databases as they are on disk, volumes as they are, and the largest of them once more): choose a larger disk or --no-volumes")
    try:
        _mkdir(dest)
    except FileExistsError:
        raise ExportError(f"{dest} exists: an export goes into a new directory") from None
    return dest


def _apps(p, ctx, dest: Path) -> int:
    _mkdir(dest / "apps")
    n = 0
    for n, (app, env) in enumerate(environments(ctx), 1):
        act = p.read_json(ctx.env_dir(app, env) / "active.json") or {}
        rid = act.get("release")
        d = dest / "apps" / app
        if not d.exists():
            _mkdir(d)
        _mkdir(d / env)
        spec = p.stored_spec(ctx, app, env, rid) if rid else None
        for name, body in (("active.json", act), ("spec.json", spec)):
            if body is not None:
                with _create(d / env / name) as f:
                    f.write((json.dumps(body, indent=1) + "\n").encode())
    return n


def _services(p, ctx, repo: dict, fail) -> tuple[dict[str, dict], dict[str, dict], list[str]]:
    """({service: the record of its dumps}, {service: {"ok"}}, what is left out)."""
    import services as sv
    dumps, done, out = {}, {}, []
    for svc in sv.all_services(ctx):
        name = svc["name"]
        if svc.get("stopped"):
            out.append(f"service {name}: stopped, so there is no dump of it: its volume is here as the engine left it")
            continue
        try:
            man = sv.dump(p, ctx, name, svc, repo)
        except Exception as e:  # noqa: BLE001 - the others are exported; this one is named, and the export is not called whole
            fail(f"service {name}", e)
            done[name] = {"ok": False}
            continue
        for db, why in (man.get("failed") or {}).items():
            fail(f"database {name}/{db}", RuntimeError(why))
        out += [f"database {name}/{db}: it accepts no connections (kept by a point-in-time replace?)" for db in man.get("skipped") or []]
        dumps[name], done[name] = man, {"ok": not man.get("failed")}
    return dumps, done, out


def _stored_volumes(dest: Path) -> dict[str, dict]:
    """What the services' own code stored of volumes already (a Supabase stack's files)."""
    return {part["path"]: part for rec in openrepo.index(dest) for part in rec["parts"] if "tar" in part}


def _files(p, ctx, dest: Path, volumes: bool, pause_s: float, recipient: str) -> tuple[list[dict], dict[str, dict], list[str]]:
    """(the parts of the files' snapshot, what is of one moment, what is not whole)."""
    import backuprun
    import services as sv
    had, given = _stored_volumes(dest), p.host_dir_paths(ctx)
    own = {v for s in sv.all_services(ctx) for v in _of_service(p, s)}
    parts, trees, odd, taken = [], [], [], set()
    (dest / "volumes").mkdir(mode=0o700, exist_ok=True)
    for x in backuprun.paths(p, ctx):
        m = openrepo.OF_VOLUME.search(x)
        app = bool(m) or x in given
        if app and not volumes or not os.path.isdir(x):
            continue
        if x in had:
            parts.append(had[x])
            continue
        rel = f"volumes/{m[1]}.tar" if m else _named(dest, "directories" if app else "server", x, taken)
        if not app:                                    # backup.env has the backups' keys in it, and nobody but this platform reads the rest
            rel += ".age"
        parts.append({"path": x, "tar": rel, **({} if app else {openrepo.SEALED: True})})
        if m and m[1] in own:                          # an engine's own, or its archive, whose files are written once
            odd += [f"{rel}: {line}" for line in _live_tar(p, x, dest / rel)]
        elif app:
            trees.append((x, rel))
        else:
            with _create(dest / rel) as whole, openrepo.sealing(whole, recipient) as f:
                _, _, bad = openrepo.pack(f, x, without=_not_exported(ctx, x))
            odd += [f"{rel}: {line}" for line in bad if "became shorter" not in line]      # a log of the platform that began anew
    moments, more = _tree_tars(p, ctx, dest, trees, pause_s)
    return parts, moments, odd + more


def _of_service(p, svc: dict) -> list[str]:
    return [m["Name"] for m in json.loads(p.run(["docker", "inspect", "-f", "{{json .Mounts}}", svc["container"]], check=False).stdout or "[]") or [] if m.get("Name")]


def _named(dest: Path, folder: str, path: str, taken: set[str]) -> str:
    (dest / folder).mkdir(mode=0o700, exist_ok=True)
    name = re.sub(r"[^A-Za-z0-9._-]", "_", path.strip("/").replace("/", "-")).lstrip(".")[:120] or "root"
    for n in range(1, 10_000):                         # /srv/a-b and /srv/a/b
        rel = f"{folder}/{name}{f'-{n}' if n > 1 else ''}.tar"
        if rel not in taken:
            taken.add(rel)
            return rel
    raise ExportError(f"{path}: too many directories of one name")


def _not_exported(ctx, path: str) -> set[str]:
    """As in a backup: the keys, the clone of the desired state (it is made anew), and copies on their way."""
    import backuprun
    import sqlitecopy
    stage = backuprun.sqlite_stage(ctx)
    return {os.path.relpath(x, path) for x in ("/etc/paas/keys", ctx.state / "repo", stage, stage.with_name(sqlitecopy.SHIPPING)) if str(x).startswith(path + "/")}


def _images(p, ctx, repo: dict, fail) -> dict:
    import recovery
    try:
        got = recovery.store_images(p, ctx, repo)
    except Exception as e:  # noqa: BLE001 - the data is there without them; the export is not called whole
        fail("images", e)
        return {}
    for ref in got.get("absent") or []:
        fail(f"image {ref[:80]}", RuntimeError("it is not in this server's registry any more"))
    return got


def export(p, ctx, to: str, volumes: bool = True, pause_s: float = PAUSE_S) -> dict:
    import backuprun
    import recovery
    import services
    try:
        repo = {**os.environ, openrepo.RECIPIENT: services.recipient(ctx)}
    except OSError as e:
        raise ExportError(f"this server has no key of its own yet, and what only it may open is encrypted in an export: {e}") from e
    dest, t0 = _new(p, ctx, to, volumes), time.time()
    repo["RESTIC_REPOSITORY"] = f"export:{dest}"
    failed: list[dict] = []

    def fail(part: str, e: Exception) -> None:
        failed.append({"part": part, "error": p.tail_text(p.redact(str(e) or type(e).__name__), 300)})
    openrepo.begin(dest)
    before = [(a, e, (ctx.active(a, e) or {}).get("release")) for a, e in environments(ctx)]
    p.git(ctx, "-C", str(ctx.repo), "bundle", "create", str(dest / "state.bundle"), "--all")
    os.chmod(dest / "state.bundle", 0o600)
    done = {"environments": _apps(p, ctx, dest)}
    _mkdir(dest / "services")
    dumps, ok, skipped = _services(p, ctx, repo, fail)
    kinds = [i.get("database") for m in dumps.values() for i in m.get("items") or []]
    done |= {"databases": sum(x != "dataset" for x in kinds), "datasets": kinds.count("dataset")}
    parts, moments, odd = _files(p, ctx, dest, volumes, pause_s, repo[openrepo.RECIPIENT])
    done["volumes"] = sum(x["tar"].startswith("volumes/") for x in parts)
    snap = openrepo.note(dest, ["paas"], parts, len(parts), 0)["snapshot_id"]
    skipped += [f"{rel}: not of one moment: {m['why']}" for rel, m in moments.items() if "why" in m] + odd
    if volumes:
        skipped += [f"volume {v} of {app}: in no backup ([backup] volumes in its paas.toml), and not here either"
                    for app, vols in backuprun.not_backed_up(p, ctx).items() for v in vols]
    else:
        skipped.append("volumes: left out (--no-volumes)")
        failed.append({"part": "volumes", "error": "left out (--no-volumes)"})
    images = _images(p, ctx, repo, fail)
    done["images"] = len(images.get("images") or [])
    if images.get("off"):
        skipped.append("images: what was built on this server is left out (backup_images = false in platform.toml)")
    for a, e, was in before:
        if (now := (ctx.active(a, e) or {}).get("release")) != was:
            skipped.append(f"{a}/{e}: another release went live while this was made ({str(now)[:12]}): its database may be of the moment before")
    recovery.store_point(p, repo, recovery.point(p, ctx, repo, {"snapshot": snap}, {"_paths": [x["path"] for x in parts]}, ok, failed, images, dumps))
    return _listed(p, ctx, dest, t0, done, skipped, [x for x in failed if x["part"] != "volumes"], moments)


def _listed(p, ctx, dest: Path, t0: float, done: dict, skipped: list[str], failed: list[dict], moments: dict) -> dict:
    info = {"product": p.PRODUCT["name"], "version": p.VERSION, "host": socket.gethostname(), "created": p.iso(),
            "seconds": round(time.time() - t0, 1), "counts": done, "skipped": skipped, "failed": failed, "moments": moments}
    with _create(dest / "README.md") as f:
        f.write(readme(p, ctx, info).encode())
    files = []
    for root, dirs, names in os.walk(dest):
        dirs.sort()
        for n in sorted(names):
            fp = Path(root) / n
            files.append({"path": str(fp.relative_to(dest)), "bytes": fp.lstat().st_size, "sha256": _sha256(fp)})
    body = (json.dumps(info | {"files": files}, indent=1) + "\n").encode()
    with _create(dest / MANIFEST) as f:
        f.write(body)
    with _create(dest / MAC) as f:
        f.write((_mac(Path(ctx.p["age_identity"]), body) + "\n").encode())
    subprocess.run(["sync"], timeout=1800, check=False)
    size = sum(x["bytes"] for x in files)
    paused = max((m.get("paused_s") or 0 for m in moments.values()), default=0)
    ctx.event("export.created", path=str(dest), files=len(files), bytes=size, failed=len(failed), **done)
    return {"path": str(dest), "ok": not failed, "files": len(files), "bytes": size, **done, "failed": failed, "skipped": skipped, "paused_s": paused, "seconds": info["seconds"]}


def words(res: dict) -> str:
    n = [f"{res[k]} {k}" for k in ("environments", "databases", "datasets", "volumes", "images") if res.get(k)]
    out = [f"{res['path']}: {', '.join(n) or 'no app'}, {res['files']} files, {res['bytes'] / 1e6:.0f} MB, in {res['seconds']:.0f} s"]
    if res["paused_s"]:
        out.append(f"apps stood still for {res['paused_s']:g} s at the most, so that their files are of one moment")
    out += [f"NOT IN IT: {x['part']}: {x['error']}" for x in res["failed"]] + [f"to know: {x}" for x in res["skipped"]]
    out.append("it is not encrypted. What each file is, and how to read it: README.md in it")
    out.append(f"a new server from it: pctl recovery restore --kit KIT.tgz --repository export:{res['path']}   (with this server's recovery kit)")
    return "\n".join(out)


def checked(d: dict) -> str:
    return "\n".join([f"{d['path']}: all {d['files']} files are as {d['host']} wrote them at {d['created']}",
                      *[f"was not in it: {x['part']}: {x['error']}" for x in d["failed"]]])


def readme(p, ctx, info: dict) -> str:
    c = info["counts"]
    out = [f"# {info['product']} export from {info['host']}", "",
           f"Made {info['created']} by {info['product']} {info['version']} in {info['seconds']} s: "
           f"{c['environments']} environments, {c['databases']} databases, {c['datasets']} key-value datasets, "
           f"{c['volumes']} volumes, {c.get('images', 0)} images. Every file is listed in manifest.json with its SHA-256.", ""]
    if info.get("failed"):
        out += ["## Not in it, although it should be", "", *[f"* {x['part']}: {x['error']}" for x in info["failed"]], ""]
    out += ["## What is inside, and how to read it", "",
            "* `state.bundle`: the desired-state repository. `git clone state.bundle state` gives the paas.toml files "
            "and the secrets, which stay age-encrypted (their keys are in the recovery kit, not here).",
            "* `apps/APP/ENV/active.json` and `spec.json`: the release each environment runs, as applied (JSON).",
            "* `services/NAME/roles.sql`, `databases.sql` and `DB.sql`: `psql -f roles.sql`, then `psql -f databases.sql`, which makes the databases with "
            "their owners and settings (or `createdb DB`), then `psql -d DB -f DB.sql`, on any PostgreSQL of the same or a newer major version. "
            "roles.sql holds password hashes.",
            "* `services/NAME/users.sql` and `DB.sql` of a MariaDB service: `mariadb < DB.sql` makes the database and fills it, `mariadb < users.sql` makes the "
            "logins, with their rights and password hashes, on any MariaDB of the same or a newer version.",
            "* `services/NAME/dump.rdb`: a Valkey snapshot; Valkey or Redis loads it when it is its dump.rdb.",
            "* `volumes/VOLUME.tar` of an S3 service: its files are `buckets/BUCKET/KEY` in it.",
            "* `services/NAME/*.sql` of a Supabase stack: its roles, schema and data, as the Supabase command line writes them; its Storage files are the "
            "volume of its storage part.",
            "* `volumes/VOLUME.tar` and `directories/NAME.tar`: `tar --xattrs --warning=no-unknown-keyword -xpf VOLUME.tar` as root keeps owners and modes. Links are stored as links.",
            "* `images/`: an OCI image layout: `tar -C images -c . | docker load`, or `skopeo copy oci:images:NAME ...`.",
            "* `server/NAME.tar.age`, and `services/NAME/vault.sql.age` of a Supabase stack: the platform's own state and settings, and the secrets the stack "
            "keeps for its apps. They hold keys, so they are encrypted: `age -d -i host.agekey FILE`, with the key that is in the recovery kit.", "",
            f"A new server from it: install {info['product']}, then `pctl recovery restore --kit KIT.tgz --repository export:THIS_DIRECTORY` with the recovery kit "
            "of this server. It compares every file with the list, and every database with what it held when it was dumped.",
            "", "## Where this server's data lives and goes", "", *residency(p, ctx), "",
            "## What this export is not", "",
            "* Not a backup: the apps' data in it is not encrypted, it is not checked by a restore drill, and it holds what an attacker "
            "would want. Keep it where you keep the server's data, and delete it when you are done.",
            "* Not a snapshot of the whole server: each database dump is consistent on its own, and the volumes of an app are of one moment (its containers "
            "stood still for as long as `paused_s` in manifest.json says, where they wrote meanwhile). A database and the files beside it are of two moments, "
            "minutes apart at the most when both are small.",
            "* Not proof of deletion: deleting it, or data on the server, is only as final as the disk under it.", ""]
    if info["skipped"]:
        out += ["## Left out, or not as it should be", "", *[f"* {s}" for s in info["skipped"]], ""]
    return "\n".join(out)
