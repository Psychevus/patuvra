"""One export of what this server keeps for its operator, in open formats (docs/export.md).

    pctl export --to DIR [--no-volumes]

DIR must not exist yet: it is made for root alone (0700) and every file in it is created fresh (O_EXCL, O_NOFOLLOW,
0600). Inside:

  README.md                      what each file is, how to read it, and where this server's data lives and goes
  manifest.json                  every file with its size and SHA-256
  state.bundle                   the desired-state repository as a git bundle: paas.toml files, age-encrypted secrets
  apps/APP/ENV/active.json       what runs now, and the release's spec.json as applied
  services/NAME/roles.sql        PostgreSQL roles (with their password hashes)
  services/NAME/DB.sql           one plain-SQL dump per database (pg_dump, readable by any PostgreSQL)
  services/NAME/dump.rdb         a Valkey snapshot (RDB, readable by Valkey and Redis)
  volumes/VOLUME.tar             every volume the backups cover, as a tar

What is not in it, on purpose: the keys. Secrets stay encrypted inside the state repository; the keys that open them
and the backups are in the recovery kit (`pctl recovery-kit`), which is made and kept apart. A Supabase stack is listed,
not exported: its own parts need their own tools (docs/export.md).

The export is a copy taken while the apps run. Each database dump is consistent on its own (pg_dump's snapshot), and so is
each SQLite file in a volume; the other files are read one after another and are not a snapshot.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import socket
import stat
import subprocess
import tarfile
import time
from pathlib import Path

import safefs

PG_DUMP_TIMEOUT = 6 * 3600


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


def _stream(argv: list[str], dest: Path, env: dict | None = None, timeout: int = PG_DUMP_TIMEOUT) -> None:
    with _create(dest) as f:
        r = subprocess.run(argv, stdout=f, stderr=subprocess.PIPE, env=env, timeout=timeout)
    if r.returncode != 0:
        raise ExportError(f"{' '.join(argv[:4])} ... failed ({r.returncode}): "
                          f"{r.stderr.decode(errors='replace').strip()[-300:]}")


def environments(ctx) -> list[tuple[str, str]]:
    root = ctx.state / "apps"
    out = []
    for a in sorted(root.iterdir()) if root.is_dir() else []:
        if a.is_dir() and not a.is_symlink() and not a.name.startswith("."):
            out += [(a.name, e.name) for e in sorted(a.iterdir())
                    if e.is_dir() and not e.is_symlink() and (e / "active.json").is_file()]
    return out


def _volumes(p, ctx) -> list[str]:
    import backuprun
    return sorted(backuprun.volumes(p, ctx))


class _Sized:
    """A file that may be written while it is read: as many bytes as its entry in the tar says, zeros for what it lost."""
    def __init__(self, f, size: int):
        self.f, self.left, self.short = f, size, False

    def read(self, n: int = -1) -> bytes:
        n = self.left if n < 0 else min(n, self.left)
        b = self.f.read(n)
        if len(b) < n:
            self.short, b = True, b + bytes(n - len(b))
        self.left -= n
        return b


def _volume_tar(p, name: str, dest: Path) -> list[str]:
    """The volume's files as a tar: links as links (never followed), owners and modes kept, and a SQLite file as SQLite
    copies it, without its journals: its app goes on writing. Returns what is not whole in it. A file that is gone by the
    time it would be read was a temporary one."""
    import livecopy
    import sqlitecopy
    mp = json.loads(p.run(["docker", "volume", "inspect", name]).stdout)[0]["Mountpoint"]
    stage, odd = dest.with_name(".sqlite"), []
    lite = sqlitecopy.copy_all(p, [mp], stage)
    plain = {x["path"]: livecopy.state(x["path"]) for x in lite["failed"]}
    whole = {c["path"]: c["copy"] for c in lite["copies"]}
    beside = {path + x for path in whole for x in ("-wal", "-shm", "-journal")}
    try:
        with _create(dest) as f, tarfile.open(fileobj=f, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for root, dirs, files, at in os.fwalk(mp, follow_symlinks=False):
                if root == mp:
                    tar.addfile(tar.gettarinfo(mp, "."))
                for n in sorted({*dirs, *files}):
                    path = os.path.join(root, n)
                    if path not in beside and (why := _member(tar, at, n, path, os.path.join(".", os.path.relpath(path, mp)), whole.get(path))):
                        odd.append(f"{os.path.relpath(path, mp)}: {why}")
    finally:
        sqlitecopy.discard(stage)
    return odd + [f"{os.path.relpath(x['path'], mp)}: written while it was read, and SQLite could not copy it: {x['error']}"
                  for x in lite["failed"] if livecopy.state(x["path"]) != plain[x["path"]]]


def _member(tar, at: int, n: str, path: str, arc: str, whole: str | None) -> str:
    """One entry of the directory `at`; what is wrong with it, or ''. A file is opened there, and never through a link: the
    app may put one in its place at any moment."""
    try:
        if not stat.S_ISREG(os.stat(n, dir_fd=at, follow_symlinks=False).st_mode):
            if (ti := tar.gettarinfo(path, arc)) is not None:         # a socket is nothing a tar can hold
                tar.addfile(ti)
            return ""
        with os.fdopen(os.open(n, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=at), "rb") as f:
            ti = tar.gettarinfo(arcname=arc, fileobj=f)
            if not whole or not ti.isreg():                           # a second name of a file is a link to the first
                body = _Sized(f, ti.size)
                tar.addfile(ti, body if ti.isreg() else None)
                return "it became shorter while it was read" if body.short else ""
        with safefs.ropen(whole, "rb") as f:
            ti.size = os.fstat(f.fileno()).st_size
            tar.addfile(ti, f)
        return ""
    except FileNotFoundError:
        return ""
    except OSError as e:
        return f"could not be read: {e.strerror or e}"


def estimate(p, ctx, volumes: bool) -> int:
    """Bytes the export may need: each running database's size on disk (a plain dump has no indexes, so it is
    usually smaller) and the volumes' files."""
    import services as sv
    total = 0
    for svc in sv.all_services(ctx):
        if svc.get("kind") == "postgres" and not svc.get("stopped"):
            with contextlib.suppress(Exception):
                total += int(sv._exec(p, svc, "SELECT coalesce(sum(pg_database_size(datname)), 0) FROM pg_database").strip())
    if volumes:
        for v in _volumes(p, ctx):
            with contextlib.suppress(Exception):
                mp = json.loads(p.run(["docker", "volume", "inspect", v]).stdout)[0]["Mountpoint"]
                for root, _, names in os.walk(mp):
                    total += sum(os.lstat(os.path.join(root, n)).st_size for n in names)
    return total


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


def residency(p, ctx) -> list[str]:
    """Where this server's data lives and where copies of it go, from its own configuration. What cannot be found out is
    said to be unknown: "none" is a claim about people's data."""
    lines = [f"* Live data: on this server ({socket.gethostname()}): the state tree {ctx.state}, the configuration in "
             "/etc/paas, and Docker volumes. Nothing in this export came from anywhere else."]
    for name, line in (("Backups", _backups_line), ("Warm standby", _standby_line)):
        try:
            lines.append(line(p, ctx))
        except Exception as e:                   # noqa: BLE001
            lines.append(f"* {name}: not known, its settings could not be read ({p.redact(str(e))[:160]}).")
    lines.append("* Visitors reach the apps through this server's edge; the tunnel and the AI provider, when configured, "
                 "see traffic or questions, not this export (`pctl integrations list` names what is connected).")
    return lines


def export(p, ctx, to: str, volumes: bool = True) -> dict:
    import services as sv
    dest = Path(to)
    if not dest.is_absolute():
        raise ExportError("--to needs an absolute path")
    parent = dest.parent
    if parent.is_symlink() or not parent.is_dir():
        raise ExportError(f"{parent} is not a directory (a link is refused)")
    need = estimate(p, ctx, volumes)
    free = os.statvfs(parent).f_bavail * os.statvfs(parent).f_frsize
    if need * 1.1 > free:
        raise ExportError(f"{parent} has {free >> 20} MiB free; the export needs about {need >> 20} MiB "
                          "(databases as they are on disk, volumes as they are): choose a larger disk or --no-volumes")
    try:
        _mkdir(dest)
    except FileExistsError:
        raise ExportError(f"{dest} exists: an export goes into a new directory") from None
    t0 = time.time()
    skipped, done = [], {"environments": 0, "databases": 0, "datasets": 0, "volumes": 0}

    b = dest / "state.bundle"
    p.git(ctx, "-C", str(ctx.repo), "bundle", "create", str(b), "--all")
    os.chmod(b, 0o600)

    _mkdir(dest / "apps")
    for app, env in environments(ctx):
        edir = ctx.env_dir(app, env)
        act = p.read_json(edir / "active.json") or {}
        rid = act.get("release")
        d = dest / "apps" / app
        if not d.exists():
            _mkdir(d)
        _mkdir(d / env)
        with _create(d / env / "active.json") as f:
            f.write((json.dumps(act, indent=1) + "\n").encode())
        spec = p.stored_spec(ctx, app, env, rid) if rid else None
        if spec:
            with _create(d / env / "spec.json") as f:
                f.write((json.dumps(spec, indent=1) + "\n").encode())
        done["environments"] += 1

    _mkdir(dest / "services")
    for svc in sv.all_services(ctx):
        name, kind = svc["name"], svc.get("kind")
        if svc.get("stopped"):
            skipped.append(f"service {name}: stopped (start it to export it)")
            continue
        if kind not in ("postgres", "valkey"):
            skipped.append(f"service {name}: {kind} stacks are not exported by this version (docs/export.md)")
            continue
        sd = dest / "services" / name
        _mkdir(sd)
        c = svc["container"]
        if kind == "postgres":
            _stream(["docker", "exec", c, "pg_dumpall", "-U", "postgres", "--roles-only"], sd / "roles.sql", timeout=600)
            dbs, shut = sv.databases_of(p, svc)
            skipped += [f"database {name}/{db}: it accepts no connections (kept by a point-in-time replace?)" for db in shut]
            for db in dbs:
                if "/" in db or db.startswith("."):
                    skipped.append(f"database {name}/{db}: a name that is not a plain file name")
                    continue
                _stream(["docker", "exec", c, "pg_dump", "-U", "postgres", "-Fp", "--no-password", db], sd / f"{db}.sql")
                done["databases"] += 1
        else:
            env = {**os.environ, "REDISCLI_AUTH": sv._open(p, ctx, sv.secret_dir(ctx) / name / "admin.age").strip()}
            _stream(sv.rdb_stream(c), sd / "dump.rdb", env=env, timeout=1800)
            done["datasets"] += 1

    if volumes:
        import backuprun
        _mkdir(dest / "volumes")
        for v in _volumes(p, ctx):
            if "/" in v or v.startswith("."):
                continue
            skipped += [f"volume {v}, {x}" for x in _volume_tar(p, v, dest / "volumes" / f"{v}.tar")]
            done["volumes"] += 1
        skipped += [f"volume {v} of {app}: in no backup ([backup] volumes in its paas.toml), and not here either"
                    for app, vols in backuprun.not_backed_up(p, ctx).items() for v in vols]
        skipped += [f"directory {d}: given to apps ([host_dirs]). It is yours, and not copied here" for d in p.host_dir_paths(ctx)]
    else:
        skipped.append("volumes: left out (--no-volumes)")

    files = []
    for root, dirs, names in os.walk(dest):
        dirs.sort()
        for n in sorted(names):
            fp = Path(root) / n
            files.append({"path": str(fp.relative_to(dest)), "bytes": fp.lstat().st_size, "sha256": _sha256(fp)})
    info = {"product": p.PRODUCT["name"], "version": p.VERSION, "host": socket.gethostname(), "created": p.iso(),
            "seconds": round(time.time() - t0, 1), "counts": done, "skipped": skipped, "files": files}
    with _create(dest / "manifest.json") as f:
        f.write((json.dumps(info, indent=1) + "\n").encode())
    with _create(dest / "README.md") as f:
        f.write(readme(p, ctx, info).encode())
    ctx.event("export.created", path=str(dest), files=len(files), bytes=sum(x["bytes"] for x in files), **done)
    return {"path": str(dest), "files": len(files), "bytes": sum(x["bytes"] for x in files), **done,
            "skipped": skipped, "seconds": info["seconds"]}


def readme(p, ctx, info: dict) -> str:
    c = info["counts"]
    out = [f"# {info['product']} export from {info['host']}", "",
           f"Made {info['created']} by {info['product']} {info['version']} in {info['seconds']} s: "
           f"{c['environments']} environments, {c['databases']} databases, {c['datasets']} key-value datasets, "
           f"{c['volumes']} volumes. Every file is listed in manifest.json with its SHA-256.", "",
           "## What is inside, and how to read it", "",
           "* `state.bundle`: the desired-state repository. `git clone state.bundle state` gives the paas.toml files "
           "and the secrets, which stay age-encrypted (their keys are in the recovery kit, not here).",
           "* `apps/APP/ENV/active.json` and `spec.json`: the release each environment runs, as applied (JSON).",
           "* `services/NAME/roles.sql` then `services/NAME/DB.sql`: `psql -f roles.sql`, then `createdb DB` and "
           "`psql -d DB -f DB.sql` on any PostgreSQL of the same or a newer major version. roles.sql holds password "
           "hashes.",
           "* `services/NAME/dump.rdb`: a Valkey snapshot; Valkey or Redis loads it when it is its dump.rdb.",
           "* `volumes/VOLUME.tar`: `tar -xpf VOLUME.tar` as root keeps owners and modes. Links are stored as links.",
           "", "## Where this server's data lives and goes", "", *residency(p, ctx), "",
           "## What this export is not", "",
           "* Not a backup: it is not encrypted, not checked by a restore drill, and holds everything an attacker "
           "would want. Keep it where you keep the server's data, and delete it when you are done.",
           "* Not a snapshot of the whole server: each database dump and each SQLite file is consistent on its own, the "
           "other files of a volume are copied one after another while the apps run.",
           "* Not proof of deletion: deleting it, or data on the server, is only as final as the disk under it.", ""]
    if info["skipped"]:
        out += ["## Left out", "", *[f"* {s}" for s in info["skipped"]], ""]
    return "\n".join(out)
