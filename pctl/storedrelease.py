"""A release as it is kept, and what root takes from it: only what root wrote itself, checked against its own seal."""
from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import stat
from pathlib import Path

import clock
import composefile
import copycount
import safefs


def persist_release(p, ctx, spec: dict, override: dict) -> Path:
    rdir = ctx.release_dir(spec["app"], spec["env"], spec["release"])
    rdir.mkdir(parents=True, exist_ok=True)
    p.write_atomic(rdir / "compose.json", json.dumps(composefile.composed(spec["compose"]), indent=2))
    p.write_atomic(rdir / "override.json", json.dumps(override, indent=2))
    identity = release_identity(spec)
    if p.id_of(spec) == spec["release"]:
        public = {**identity, "release": spec["release"], "project": spec["project"]}
        p.write_atomic(rdir / "spec.json", json.dumps(public, indent=2, default=str))
        if spec.get("_secrets_ct"):
            p.write_atomic(rdir / "secrets.env.age", spec["_secrets_ct"], mode=0o600)
    elif not (rdir / "spec.json").exists():
        # only a stored release (a rollback, a revive) differs from its id: in memory, root fills in what it
        # re-derives (this host's directory grants); the stored files stay as root first wrote them
        raise p.PctlError(f"{spec['app']}/{spec['env']}: release {spec['release'][:12]} does not match its id")
    return rdir


# A release directory lives in the state tree, which the broker may write. Up to 0.19 reconcile, the watchdog, boot and
# the job runner (root, the real Docker socket, no guard) ran `docker compose` on the compose.json and override.json
# kept there, and only spec.json was checked against policy: an override.json edited by a broker that was taken over
# (privileged, the host's / mounted) reached dockerd unchecked when the watchdog revived a container. Now those
# processes render both files again from the release's checked spec, in memory, into a directory only they can write
# (/run/paas-exec/<project>), and compose reads them from there. The broker itself keeps using the release directory:
# everything it asks of Docker passes the Docker guard.
def exec_root(ctx) -> Path:
    if ctx.p.get("exec_dir"):
        return Path(ctx.p["exec_dir"])
    return ctx.run.with_name(ctx.run.name + "-exec")          # /run/paas -> /run/paas-exec (outside the broker's paths)


def _private_dir(p, d: Path) -> None:
    d.mkdir(mode=0o700, exist_ok=True)
    st = os.lstat(d)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise p.PctlError(f"{d} is not a private directory of this user (link, owner or mode): refusing to run from it")


def stage_release(p, ctx, spec: dict, override: dict | None = None) -> Path:
    """The directory `docker compose` reads this release from. Outside the broker's sandbox: the release's compose file
    and override rendered from the checked spec (never read back from the state tree) into a root-only directory."""
    if os.environ.get("PAAS_SANDBOXED") == "1":
        return ctx.release_dir(spec["app"], spec["env"], spec["release"])
    if spec.get("project") != f"{spec['app']}-{spec['env']}-{spec['release'][:12]}":
        raise p.PctlError(f"{spec['app']}/{spec['env']}: release {spec['release'][:12]} names another project")
    return stage_files(p, ctx, spec["project"], spec["compose"], p.render_override(ctx, spec) if override is None else override)


def stage_files(p, ctx, project: str, compose: dict, override: dict) -> Path:
    base = exec_root(ctx)
    base.parent.mkdir(parents=True, exist_ok=True)
    _private_dir(p, base)
    d = base / project
    _private_dir(p, d)
    for name, body in (("compose.json", composefile.composed(compose)), ("override.json", override)):
        fd = os.open(d / f".{name}.tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps(body, indent=2))
        os.replace(d / f".{name}.tmp", d / name)
    return d


def stage_extra(p, ctx, xdir: Path, name: str, body: dict) -> Path:
    """One more Compose file beside a staged release (a job's or a release command's per-run override), written only
    where the broker cannot write: in the private staging directory itself, created new (O_EXCL, never through a
    link). Inside the broker's sandbox the release directory is its own and everything it runs passes the guard."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,120}\.json", name):
        raise p.PctlError(f"invalid staged file name {name!r}")
    if os.environ.get("PAAS_SANDBOXED") == "1":
        path = ctx.run / "jobs" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        p.write_atomic(path, json.dumps(body))
        return path
    p._require_private_stage(xdir, [])
    path = Path(xdir) / name
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(body))
    return path


def unstage_release(ctx, project: str) -> None:
    if os.environ.get("PAAS_SANDBOXED") != "1" and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,80}", project or ""):
        shutil.rmtree(exec_root(ctx) / project, ignore_errors=True)


# A release directory lives in the state tree, which the console broker writes. A release's id is the digest of what
# it is (build_spec: the render, the Compose file, the environment, the meta, the secrets' digest), so root checks
# every stored release against its own id before using any of it: a spec edited after root wrote it no longer
# matches its id, nor a secrets file its digest. Up to 0.23.0 root used a stored spec as found, re-checking the
# Compose file and the environment against policy but not the meta: a broker taken over that edited a previously
# active release's bindings and asked for a rollback had root run ALTER ROLE <any role> PASSWORD and hand that role's
# new password to the app (the PostgreSQL superuser's, or another app's role), and seed a fresh database from any
# database of the service; at every boot root decrypted the named role's credentials into the app's files.
# A release made up whole (a new id, consistent with itself) still passes the id check, so what the renderer always
# derives is checked as well: each binding's role is the environment's own. Which database a role may have and seed
# from is decided where it takes effect, from PostgreSQL's own catalogue (services.ensure_binding).
# Releases written by a version whose id covered other fields than today's are recorded once, at the upgrade, by
# `pctl releases seal-legacy` (bootstrap), in root's own directory beside the ledger's mirror.
def release_identity(spec: dict) -> dict:
    """What a release id is the digest of: everything persist_release stores but the id, the project and a verdict."""
    return {k: v for k, v in spec.items() if k not in ("release", "project", "violations") and not str(k).startswith("_")}


def id_of(p, spec: dict) -> str:
    """The id a release's contents give it (build_spec computes it the same way)."""
    return p.sha256_hex(p.canonical(release_identity(spec)))


def legacy_releases_path(ctx) -> Path:
    """Root's own record (beside the ledger's mirror, outside the broker's paths); a standby receives the primary's."""
    import jobs as _jobs
    return _jobs.mirror_dir(ctx) / "legacy-releases.json"


def legacy_releases(p, ctx) -> dict | None:
    rec = p.read_json(legacy_releases_path(ctx))
    return rec if isinstance(rec, dict) and isinstance(rec.get("releases"), dict) else None


def stored_release_problems(p, ctx, app: str, env: str, rid: str, spec: dict, ct: bytes | None) -> list[str]:
    """Why a stored release is not one root wrote (empty: it is)."""
    bad = []
    if (spec.get("app"), spec.get("env"), spec.get("release")) != (app, env, rid):
        return ["its spec does not match its location"] if spec else ["its spec.json cannot be read"]
    if spec.get("project") != f"{app}-{env}-{rid[:12]}":           # the one stored field its id does not cover
        return ["its spec names another Compose project"]
    digest = p.id_of(spec)
    if digest != rid and p.in_broker():
        pass        # the console broker cannot read root's list of older releases, nor needs to: it writes this tree
    elif digest != rid:
        legacy = (legacy_releases(p, ctx) or {"releases": {}})["releases"].get(f"{app}/{env}/{rid}")
        if not (isinstance(legacy, dict) and legacy.get("spec") == p.sha256_hex(p.canonical(spec))
                and legacy.get("secrets") == (p.sha256_hex(ct) if ct else None)):
            return ["its spec is not the one its id was computed from (it was changed after root wrote it)"]
    elif spec.get("secrets_sha256") != (p.sha256_hex(ct) if ct else None):
        return ["its secrets file is not the one the release names"]
    import services as _svc
    role = _svc.role_name(app, env)
    for name, b in ((spec.get("meta") or {}).get("bindings") or {}).items():
        if not isinstance(b, dict):
            bad.append(f"binding {name} is not a table")
            continue
        if b.get("role") != role:
            bad.append(f"binding {name} names the role {b.get('role')!r}, not this environment's ({role})")
    return bad


def all_stored_releases(p, ctx) -> list[tuple[str, str, str]]:
    """(app, env, release id) of every release directory in the state tree, links and odd names left out."""
    out, base = [], ctx.state / "apps"
    if base.is_symlink() or not base.is_dir():
        return out
    for a in sorted(base.iterdir()):
        if not p.NAME_RE.match(a.name) or a.is_symlink() or not a.is_dir():
            continue
        for e in sorted(a.iterdir()):
            r = e / "releases"
            if not (p.ENV_RE.match(e.name) or p.PREVIEW_RE.match(e.name)) or e.is_symlink() or r.is_symlink() or not r.is_dir():
                continue
            out += [(a.name, e.name, d.name) for d in sorted(r.iterdir())
                    if p.RID_RE.match(d.name) and not d.is_symlink() and d.is_dir()]
    return out


def _stored(p, ctx, app: str, env: str, rid: str) -> tuple[dict | None, bytes | None]:
    rdir = ctx.release_dir(app, env, rid)
    spec = p.read_json(rdir / "spec.json")
    ct = rdir / "secrets.env.age"
    try:
        ctb = safefs.read_bytes(ct) if ct.exists() else None
    except OSError:
        ctb = b""
    return (spec if isinstance(spec, dict) else {} if (rdir / "spec.json").exists() else None), ctb     # {}: damaged


def release_integrity(p, ctx) -> dict:
    """`pctl release-integrity check`: every stored release root would refuse, and why."""
    refused, n = [], 0
    for app, env, rid in all_stored_releases(p, ctx):
        spec, ct = _stored(p, ctx, app, env, rid)
        if spec is None:
            continue
        n += 1
        bad = p.stored_release_problems(ctx, app, env, rid, spec, ct)
        if bad:
            refused.append({"app": app, "env": env, "release": rid, "why": bad})
    legacy = legacy_releases(p, ctx) if not p.in_broker() else None
    return {"releases": n, "refused": refused,
            "legacy": {"sealed_at": legacy.get("sealed_at"), "count": len(legacy["releases"])} if legacy else None}


def seal_legacy(p, ctx, again: bool = False) -> dict:
    """`pctl release-integrity seal-legacy` (root; bootstrap runs it): record, once, the stored releases whose ids were
    computed by an older version from other fields than today's, as they are now, so that root keeps using them. Run
    at the upgrade that brings the check: what the tree holds then is taken as root wrote it (trust on first use);
    every release written since is checked against its own id. `--again` records what is there now, after a person has
    looked at what `pctl release-integrity check` lists (a release restored from another host, say)."""
    if p.in_broker():
        raise p.PctlError("pctl release-integrity seal-legacy runs as root, outside the broker")
    path = legacy_releases_path(ctx)
    cur = legacy_releases(p, ctx)
    if os.path.lexists(path) and not again:              # one that cannot be read was sealed too: nothing is taken on trust twice
        return {"sealed": 0, "count": len(cur["releases"]) if cur else 0, "sealed_at": cur and cur.get("sealed_at"),
                "why": "sealed once already" if cur else f"{path} cannot be read: look at what check refuses, then --again"}
    out = {}
    for app, env, rid in all_stored_releases(p, ctx):
        spec, ct = _stored(p, ctx, app, env, rid)
        key = f"{app}/{env}/{rid}"
        if spec is None or (spec.get("app"), spec.get("env"), spec.get("release")) != (app, env, rid) or p.id_of(spec) == rid:
            continue
        out[key] = {"spec": p.sha256_hex(p.canonical(spec)), "secrets": p.sha256_hex(ct) if ct else None, "at": p.iso()}
    __import__("jobs").make_ledger(ctx)
    p.write_atomic(path, json.dumps({"sealed_at": p.iso(), "version": p.VERSION, "releases": out}, indent=1, sort_keys=True),
                 mode=0o600)
    if out or again:                                    # a new server has none: nothing happened there
        ctx.event("release.legacy_sealed", count=len(out), again=again)
    return {"sealed": len(out), "count": len(out), "sealed_at": p.iso(), "why": None}


def stored_spec(p, ctx, app: str, env: str, rid: str) -> dict | None:
    """A stored release's spec for what root reads of it outside a deploy (routes, memory, a canary's judgement), with how many
    copies of it run now: None when it is missing or is not one root wrote (an event says why)."""
    return copycount.with_copies(ctx, p.spec_as_stored(ctx, app, env, rid))


def spec_as_stored(p, ctx, app: str, env: str, rid: str) -> dict | None:
    """The same for whom the number of copies is nothing to (a job)."""
    if not p.RID_RE.match(rid or ""):
        return None
    spec, ctb = _stored(p, ctx, app, env, rid)
    if spec is None:
        return None
    bad = p.stored_release_problems(ctx, app, env, rid, spec, ctb)
    if bad:
        if p.once_per(ctx, app, env, f"release-refused:{rid[:12]}", 3600):
            ctx.event("release.refused", app=app, env=env, release=rid, why="; ".join(bad[:3]))
        return None
    return spec


def load_release(p, ctx, app: str, env: str, rid: str) -> dict:
    p.validate_target(app, env)
    if not p.RID_RE.match(rid or ""):  # no paths, only release ids
        raise p.PctlError(f"invalid release id {rid!r}")
    rdir = p.under(ctx.state / "apps", ctx.release_dir(app, env, rid))
    spec = p.read_json(rdir / "spec.json")
    if not spec:
        raise p.PctlError(f"{app}/{env}: release {rid} not found")
    if (spec.get("app"), spec.get("env"), spec.get("release")) != (app, env, rid):
        raise p.PctlError(f"{app}/{env}: release {rid} spec does not match its location")
    ct = rdir / "secrets.env.age"
    spec["_secrets_ct"] = safefs.read_bytes(ct) if ct.exists() else None
    bad = p.stored_release_problems(ctx, app, env, rid, {k: v for k, v in spec.items() if k != "_secrets_ct"},
                                  spec["_secrets_ct"])
    if bad:                     # nothing of it is used: not its Compose file, its meta, nor its secrets
        if p.once_per(ctx, app, env, f"release-refused:{rid[:12]}", 3600):
            ctx.event("release.refused", app=app, env=env, release=rid, why="; ".join(bad[:3]))
        raise p.PctlError(f"{app}/{env}: release {rid[:12]} is refused: " + "; ".join(bad[:3]),
                        hint="a stored release changed after root wrote it, or was not written by root: pctl doctor")
    # stored specs are re-checked against *current* policy (a stored release is not trusted
    # just because it once passed; policy may have tightened since)
    meta = spec["meta"]
    spec["violations"] = p.check_policy(ctx, app, {"route_service": meta["route_service"]},
                                      spec["env_config"], spec["compose"])
    if spec.get("project") != f"{app}-{env}-{rid[:12]}":
        spec["violations"].append("the stored release names another project")
    # host directories come from this host's grants (platform.toml), never from what the stored release says
    mounts, bad = p.host_dir_mounts(ctx, app, env, spec["env_config"])
    if meta.get("host_dirs") and meta["host_dirs"] != mounts:
        bad = [*bad, "the stored release mounts host directories this host does not grant"]
    if mounts:
        meta["host_dirs"] = mounts
    else:
        meta.pop("host_dirs", None)
    spec["violations"] += bad
    return copycount.with_copies(ctx, spec)


def rotate_history(p, path: Path, max_bytes: int = 1_000_000, keep_lines: int = 1000, keep=None) -> None:
    """Cut a jsonl file root appends to back to its newest `keep_lines` lines once it is over `max_bytes`. Up to 0.21.0
    this read the whole file by name: a link there to a large file made root read all of it into memory, and a
    record file that grew past the reader's bound read as empty. Now only the file's end is read, through safefs; a
    link or a FIFO is left alone (the append that follows refuses it). With `keep`, the whole file is read (bounded)
    and `keep(lines)` says what stays: the release-command ledger keeps the newest entry of every release, because
    dropping one could make a finished command run again."""
    try:
        st = os.lstat(path)
    except OSError:
        return
    if not stat.S_ISREG(st.st_mode) or st.st_size <= max_bytes:
        return
    try:
        if keep is None:
            data = safefs.read_tail(Path(path), max_bytes, p._UNTRUSTED_TREES)
            lines = [b.decode("utf-8", "replace") for b in safefs.last_lines(data, keep_lines)]
        else:
            lines = keep(p.read_lines(Path(path), strict=True))
        p.write_atomic(path, "".join(line + "\n" for line in lines if line.strip()))
    except (OSError, p.PctlError) as e:
        p.log("warn", "record file not rotated", path=str(path), error=type(e).__name__)


def tail_lines(p, path: Path, limit: int = 1_000_000, max_lines: int = 20_000) -> list[str]:
    """The newest whole lines (at most `max_lines`) in the last `limit` bytes of a record file; [] when it is missing
    or not a regular file."""
    try:
        data = safefs.read_tail(Path(path), limit, p._UNTRUSTED_TREES)
        return [b.decode("utf-8", "replace") for b in safefs.last_lines(data, max_lines)]
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as e:
        p.log("warn", "unreadable record file ignored", path=str(path), error=type(e).__name__)
        return []


def record(p, ctx, spec: dict, result: str, **kv) -> None:
    path = ctx.env_dir(spec["app"], spec["env"]) / "history.jsonl"
    rotate_history(p, path)
    p.append_jsonl(path, {"ts": p.iso(), "release": spec["release"], "project": spec["project"], "result": result,
                        **({"actor": ctx.actor} if ctx.actor else {}), **kv})
    if result == "active":                        # root's own record of what ran, for image-gc
        import imagegc
        import holds
        holds.resume(p, ctx, spec["app"], spec["env"], spec["release"])      # brought back: no longer left
        imagegc.note_active(p, ctx, spec)
        if kv.get("data") is not None:            # and of the database it ran on (datastate.note, 0.25)
            import datastate
            datastate.note(p, ctx, spec["app"], spec["env"], spec["release"], kv["data"])


def once_per(p, ctx, app: str, env: str, key: str, window: int = 3600) -> bool:
    """True if `key` was not reported for app/env within `window` seconds (anti-spam for the 60 s loop)."""
    path = ctx.env_dir(app, env) / "reported.json"
    seen = p.read_json(path, {}) or {}
    if clock.within(seen.get(key), window, p.now()):
        return False
    seen = {k: v for k, v in seen.items() if clock.within(v, 86400, p.now())}
    seen[key] = p.now()
    p.write_atomic(path, json.dumps(seen))
    return True
