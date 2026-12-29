"""`pctl recovery images`: what the releases here need of this server's own registry and is not in it any more, out of the backups.

    lacking(p, ctx)             {REPOSITORY@DIGEST: [APP/ENV RELEASE, ...]} of the releases that serve and the ones before them
    bring(p, ctx, since, who)   each of them from the newest recovery point that has it (or the one `since` begins)

An image that was built here, uploaded by a workflow or pushed by hand is in no other place. Up to 0.26 the copies in the backups were
for a whole new server only: one whose Docker had lost its data had every app to build, upload or push once more."""
from __future__ import annotations

import contextlib
import os
import secrets
from pathlib import Path

import bringback
import hostrestore
import imagegc
import intake
import lostdata
import making
import recovery
import resticcmd
import services
import sqlitecopy
import standalone
import succession
from words import plural

FILLING = "imagesback"


def _whole(root: Path | None, repo: str, digest: str) -> bool:
    try:
        return bool(root) and all(f.is_file() for f in recovery.image_files(root, repo, digest))
    except (OSError, ValueError):
        return False


def lacking(p, ctx) -> dict[str, list[str]]:
    root = recovery._registry_root(p, ctx)
    return {f"{repo}@{digest}": who for (repo, digest), who in sorted(recovery.needed_images(p, ctx).items()) if not _whole(root, repo, digest)}


def bring(p, ctx, since: str | None, who: str) -> dict:
    name = standalone.registry_name(p, ctx.p)
    if name not in standalone.REGISTRY_NAMES:
        raise p.PctlError(f"platform.toml names {name} as the registry: its images are its owner's to restore")
    lostdata.not_on_another_disk(p, ctx, "an image")
    pts = [pt for pt in recovery.points(p, ctx) if not since or any(str(pt[k]).startswith(since) for k in ("id", "ts"))]
    if since and not pts:
        raise p.PctlError(f"no recovery point {since!r}", hint="pctl recovery list")
    lost, back = lacking(p, ctx), {}
    with p.locked(ctx, FILLING):
        for pt in pts:
            held = (pt.get("images") or {}).get("images") or [] if (pt.get("images") or {}).get("snapshot") else []
            if mine := [ref for ref in lost if ref in held and ref not in back]:
                _from(p, ctx, name, pt, mine)
                back |= dict.fromkeys(mine, pt["id"])
    if back:
        ctx.event("recovery.images_back", images=len(back), points=sorted(set(back.values())), by=who)
    return {"images": back, "nowhere": {ref: _made_again(p, ctx, ref, of) for ref, of in lost.items() if ref not in back}, "needed_by": lost,
            **({"next": [bringback.look_now(p, "what waited for them")]} if back else {})}


def _made_again(p, ctx, ref: str, of: list[str]) -> str:
    cmd, how = succession.made_again(p, ctx, of[0].split("/")[0], f"{standalone.REGISTRY}/{ref}")
    return f"{cmd}   ({how})" if cmd else how


def _from(p, ctx, name: str, pt: dict, refs: list[str]) -> None:
    """Beside the registry's volume first, which may take a while and keeps nobody waiting. Then it stands still for as long as files are
    moved, with no push and no deploy on its way, as when old images are taken out of it (imagegc.py)."""
    im, env = pt["images"], services.stored_in(p, ctx, pt)
    at = hostrestore._mountpoint(p, name, {"paas.platform": "true"})
    files = hostrestore.of_a_registry(p, env, im)
    these = _of(files, {ref.split("@")[0] for ref in refs})
    need, room = sum(files[x] for x in these), max(0, sqlitecopy.room(os.statvfs(at)))
    if need > room:
        raise p.PctlError(f"{p.fmt_bytes(need)} are needed, and {at} has room for {p.fmt_bytes(room)}", hint="make room there first: pctl capacity")
    stage = at.parent / f".{secrets.token_hex(8)}"
    making.begin(p, ctx, FILLING, name, FILLING, dirs=[str(stage)])
    try:
        os.mkdir(stage, 0o700)
        p.run(["restic", "restore", f"{im['snapshot']}:{im['root']}", "--target", str(stage), "--include-file", "/dev/stdin"],
              input="".join(f"/{x}\n" for x in these), env=env, timeout=6 * 3600)
        succession.renumber(str(stage), {}, {}, succession.owner_shift(pt, ctx)["move"])
        making.settle(p)
        with imagegc._registry_quiet(p, ctx):
            p.run(["docker", "stop", "-t", "10", name], check=False, timeout=120)
            try:
                _move(p, at, stage, refs)
            finally:
                standalone._start_registry(p, name)
    except TimeoutError as e:
        raise p.PctlError(f"{e}: nothing was changed", hint="again in a few minutes: pctl recovery images") from None
    finally:
        with contextlib.suppress(making.Stays):                # it stays written down, and the next reconcile takes it away
            making.undo(p, ctx, FILLING, name)
    reg = intake.Registry(standalone.REGISTRY)
    if not imagegc.wait_ready(reg):
        raise p.PctlError(f"the files are in their place, and {name} does not answer", hint=f"docker logs {name}")
    if gone := [ref for ref in refs if not imagegc.manifest(reg, *ref.split("@", 1))]:
        raise p.PctlError(f"the files are in their place, and {name} does not know {', '.join(gone)}", hint=f"docker logs {name}")


def _of(files: dict[str, int], repos: set[str]) -> list[str]:
    """What the snapshot has of these repositories: a layer's own path does not say whose it is, the links do."""
    links = [x for x in files if any(x.startswith(f"repositories/{r}/_") for r in repos)]
    named = {x.split("/")[-2] for x in links}
    return sorted([*links, *(x for x in files if x.startswith("blobs/") and x.split("/")[-2] in named)])


def _move(p, at: Path, stage: Path, refs: list[str]) -> None:
    """What is there already stays. Blobs first, then what a repository says of its layers, its manifests last: cut off anywhere, an image is
    whole or not there."""
    try:
        todo = {f for ref in refs for f in recovery.image_files(stage, *ref.split("@", 1))}
    except (OSError, ValueError) as e:
        raise p.PctlError(f"the backup does not have all of it: {e}") from None
    root, own = at / imagegc.BASE.removeprefix("/var/lib/registry/"), os.stat(stage / "blobs")
    for f in sorted(todo):
        to = root / f.relative_to(stage)
        if not to.is_file():
            _dirs(p, at, to.parent, own.st_uid, own.st_gid)
            os.rename(f, to)


def _dirs(p, at: Path, d: Path, uid: int, gid: int) -> None:
    for x in [x for x in reversed((d, *d.parents)) if x.is_relative_to(at) and x != at]:
        if x.is_symlink():
            raise p.PctlError(f"{x} is a link: no registry makes one")
        if not x.is_dir():
            os.mkdir(x)
            resticcmd.set_dir(str(x), 0o755, uid, gid)


def said(res: dict) -> str:
    who = lambda ref: f"  {ref[:ref.index('@') + 20]}  ({', '.join(res['needed_by'][ref])})"
    out = []
    if res["images"]:
        out += [f"{plural(len(res['images']), 'image')} back in this server's registry:", *[f"{who(r)}  of {pt}" for r, pt in res["images"].items()],
                *res["next"]]
    if res["nowhere"]:
        out += ["In no backup:", *[f"{who(r)}: {how}" for r, how in res["nowhere"].items()]]
    return "\n".join(out) or "this server's registry has every image that the releases here need"
