"""A new volume belongs to the user its app runs as.

Docker gives a new volume the owner that its folder has in the image, and root where the image has none. Nothing here runs
as root, so an app whose image keeps that folder for another user could never write to it: every deploy failed with
"permission denied", and the only way out was a change to the image. Most images made for `docker run` are like that, and
with them most apps brought in from a Docker Compose file.

Before the first container of a release starts, a volume made for it gets what the image has in that folder (as Docker
would do it) and then the owner it needs. A volume whose folder the image made for that user stays as it is, and so does one
that two users of the app write to. What an environment that has served has in a volume is never touched.

Docker does its part with EACH new container for as long as the volume is empty: an image whose folder is there, root's and
empty, had its owner back before the app started, and an app that writes there late lost its folder with the next release
(R14-274). So the mounts of such a volume tell Docker to leave it alone (`nocopy`), and a volume that is still empty is
seen to here, at each deploy."""
from __future__ import annotations

import hashlib
import json
import os

import deepwalk
import making

NOTE = "owner"


def made(p, ctx, name: str) -> None:
    """Called before the volume is created: written down until it has its owner, so that a run that was killed in between
    is made good by the next one. No lock in it: no sweep takes it, or the volume, away."""
    making.begin(p, ctx, NOTE, name, "")


def hand_over(p, ctx, spec: dict) -> list[tuple[str, str, int]]:
    """The volumes that got another owner: (name in the app, user, entries). Needs the images on this server."""
    app, env, out = spec["app"], spec["env"], []
    vols = spec["compose"].get("volumes") or {}
    first = bool(vols) and never_served(ctx, app, env)
    for vname in vols:
        name, who = p.vol_name(app, env, vname), writer(spec, vname)
        new = first or making.unfinished(ctx, NOTE, name) is not None
        if who and (new or _empty(p, name)) and (n := _give(p, ctx, name, {"paas.app": app, "paas.env": env}, *who)):
            out.append((vname, who[0], n))
        if new:
            making.done(ctx, NOTE, name)
    return out


def fill(p, ctx, spec: dict, names: dict[str, str], labels: dict) -> None:
    """The same for volumes of another name: a rehearsal's own ({name in the app: Docker's name})."""
    for vname, name in names.items():
        if (who := writer(spec, vname)) and _empty(p, name):
            _give(p, ctx, name, labels, *who)


def mounts(spec: dict, service: str) -> list[dict]:
    """The mounts of this service that are ours to see to, as they are made: Docker copies nothing there."""
    return [{**m, "volume": {**(m.get("volume") or {}), "nocopy": True}}
            for m in spec["compose"]["services"][service].get("volumes") or [] if writer(spec, m.get("source"))]


def never_served(ctx, app: str, env: str) -> bool:
    """Nothing of this environment has ever been live: what its volumes hold is an attempt's. (Its user may have been changed
    since: the next attempt gets them too.) A history that cannot be read is no proof of that."""
    try:
        return not ctx.active(app, env) and not any(h.get("result") == "active" for h in ctx.history(app, env, strict=True))
    except Exception:                      # noqa: BLE001 - safefs.Unreadable, or what a damaged file raises
        return False


def writer(spec: dict, vname: str) -> tuple[str, list[tuple[str, str]]] | None:
    """(the user whose services write to this volume, where its first content comes from: [(image, folder)], the writers first);
    None when nobody writes there, or two users do."""
    at = [(bool(m.get("read_only")), str(s.get("user") or ""), s["image"], m["target"]) for s in spec["compose"]["services"].values()
          for m in s.get("volumes") or [] if m.get("source") == vname]
    users = {u for ro, u, *_ in at if not ro}
    if len(users) != 1 or not (user := users.pop()).split(":")[0].isdigit():
        return None
    return user, list(dict.fromkeys((image, folder) for _, _, image, folder in sorted(at, key=lambda x: x[0])))


def _mountpoint(p, name: str, labels: dict | None = None) -> str:
    info = json.loads(p.run(["docker", "volume", "inspect", name]).stdout)[0]
    if labels is not None:
        p._check_owner("volume", name, info, labels)
    return info["Mountpoint"]


def _empty(p, name: str) -> bool:
    return not os.listdir(_mountpoint(p, name))


def _give(p, ctx, name: str, labels: dict, user: str, sources: list[tuple[str, str]]) -> int:
    root, (uid, _, gid) = _mountpoint(p, name, labels), user.partition(":")
    helper = f"paas-owner-{hashlib.sha256(name.encode()).hexdigest()[:16]}"
    try:
        for image, folder in sources:
            p.run(["docker", "rm", "-f", "-v", helper], check=False)          # of a run that was killed, or the one before
            # never started: Docker copies what the image has in the folder when it makes a container with an empty volume there
            making.named(p, ["docker", "create", "--name", helper, "--label", "paas.scratch=true", "--network", "none", "--entrypoint", "/none",
                            "-v", f"{name}:{folder}", image], timeout=300)
            if os.listdir(root):
                break
        return own(root, ctx.host_uid(int(uid)), ctx.host_uid(int(gid)) if gid.isdigit() else -1)      # at once: a release may be serving on it
    finally:
        p.run(["docker", "rm", "-f", "-v", helper], check=False)


def own(root: str, uid: int, gid: int) -> int:
    """The tree gets this owner, unless its top has it already. The top comes last: one that was cut off is not taken for
    one that is done. On descriptors, no link followed; nothing runs in the volume yet."""
    if os.lstat(root).st_uid == uid:
        return 0

    def one(at: str, dfd: int) -> int:
        st = os.stat(at, dir_fd=dfd, follow_symlinks=False)
        if st.st_uid == uid and gid in (-1, st.st_gid):
            return 0
        os.chown(at, uid, gid, dir_fd=dfd, follow_symlinks=False)
        return 1
    n = 0
    for _base, dirs, files, dfd in deepwalk.walk(root):
        n += sum(one(x, dfd) for x in dirs + files)
    top = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        return n + one(".", top)
    finally:
        os.close(top)
