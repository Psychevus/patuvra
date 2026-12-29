"""`seed = "<env>"` (docs/environments.md): a new environment starts on a copy of another one's data of the same app.

A copy is whole or it is not there. Up to 0.26's own tests one that was cut off (a kill, lost power) was taken for the
environment's own data by the next deploy: half of the files, or half of a database, or none of it, and nobody was told. A volume's copy is written down until it is whole (making.py), and one that is not is made again from the start; a
database is filled under another name and gets its own when all of it is there."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil

import livecopy
import making
import newvolumes


def volume(p, ctx, spec: dict, vname: str) -> dict | None:
    """The volume of a release, before anything starts on it. What was copied into it, when it is new and has a seed."""
    app, env, src = spec["app"], spec["env"], spec["meta"].get("seed")
    name = p.vol_name(app, env, vname)
    labels = {"paas.app": app, "paas.env": env, "paas.backup": str(vname in spec["meta"]["backup_volumes"]).lower()}
    half = making.unfinished(ctx, "seed", name) is not None
    with _said(p, name):
        making.undo(p, ctx, "seed", name)                 # also when the seed is not asked for any more
    there = p.run(["docker", "volume", "inspect", name], check=False).returncode == 0
    if not src or not half and there:
        if not there:
            newvolumes.made(p, ctx, name)
        p.ensure_volume(name, labels)
        return None
    making.begin(p, ctx, "seed", name, "pctl")            # it names no volume yet: only one seen empty is ever removed
    p.ensure_volume(name, labels)
    got = _fill(p, ctx, app, src, env, vname)
    making.done(ctx, "seed", name)
    return got


@contextlib.contextmanager
def _said(p, name: str):
    try:
        yield
    except making.Stays as e:
        raise p.PctlError(f"seed: the half copy in {name} cannot be taken away: {e}") from e


def _fill(p, ctx, app: str, src_env: str, env: str, vname: str) -> dict | None:
    """Files are copied while the source runs. Nothing to copy from: None. A copy that fails removes the volume, so the next
    deploy starts again."""
    src, dst = p.vol_name(app, src_env, vname), p.vol_name(app, env, vname)
    r = p.run(["docker", "volume", "inspect", src], check=False)
    if r.returncode != 0:
        return None
    sinfo = json.loads(r.stdout)[0]
    p._check_owner("volume", src, sinfo, {"paas.app": app, "paas.env": src_env})
    dinfo = json.loads(p.run(["docker", "volume", "inspect", dst]).stdout)[0]
    p._check_owner("volume", dst, dinfo, {"paas.app": app, "paas.env": env})
    smp, dmp = sinfo["Mountpoint"], dinfo["Mountpoint"]
    if os.listdir(dmp):
        making.done(ctx, "seed", dst)
        raise p.PctlError(f"seed: volume {dst} is not empty; a seed only fills a new volume")
    t0, size = p.now(), p.tree_bytes(smp)
    making.begin(p, ctx, "seed", dst, "pctl", volumes=[dst])
    try:
        free = shutil.disk_usage(dmp).free
        if size > free * 0.8:
            raise p.PctlError(f"seed: copying {vname} needs {p.fmt_bytes(size)}, only {p.fmt_bytes(free)} is free")
        livecopy.tree(p, smp, dmp)
        making.settle(p)
    except BaseException:
        with contextlib.suppress(making.Stays):
            making.undo(p, ctx, "seed", dst)
        raise
    return {"volume": vname, "from": src_env, "bytes": size, "seconds": round(p.now() - t0, 1)}


def filling(database: str) -> str:
    """What a database is called until its copy is whole."""
    return f"seeding_{hashlib.sha256(database.encode()).hexdigest()[:20]}"


def database(S, p, svc: dict, b: dict) -> dict | None:
    """The database of a new binding, owned by its role and open to nobody else; with a seed, once the copy is whole."""
    role, name = S._q(b["role"]), S._q(b["database"])
    made = S._q(filling(b["database"])) if b.get("seed") else name
    if b.get("seed"):
        S._exec(p, svc, f"DROP DATABASE IF EXISTS {made} WITH (FORCE)", timeout=300)
    S._exec(p, svc, f"CREATE DATABASE {made} OWNER {role}")
    S._exec(p, svc, f"REVOKE ALL ON DATABASE {made} FROM PUBLIC")
    if not b.get("seed"):
        return None
    try:
        got = S.seed_copy(p, svc, b["seed"], filling(b["database"]), b["role"], fresh=True)
        S._exec(p, svc, f"ALTER DATABASE {made} RENAME TO {name}")
    except BaseException:
        with contextlib.suppress(S.ServiceError):          # the next deploy drops it before it starts again
            S._exec(p, svc, f"DROP DATABASE IF EXISTS {made} WITH (FORCE)", timeout=300)
        raise
    return got
