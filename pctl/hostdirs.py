"""A granted directory of this server that the app's own user cannot use.

Containers run in a range of user ids of their own (container user N is this server's 100000 + N), so a directory made by root,
or for user N, is closed to the app: it starts, serves, and fails at its first upload. The platform never changes the owner of
somebody's directory; it says which user is meant."""
from __future__ import annotations

import contextlib
import os

import issues


def closed(ctx, spec: dict) -> list[dict]:
    """[{path, target, uid, read_only}] of the mounts whose permission bits keep the app's user out. An image's own user is
    not known here, and an access list (ACL) may say more than the bits: neither is judged."""
    meta = spec.get("meta") or {}
    user = str((spec["compose"]["services"].get(meta.get("route_service")) or {}).get("user") or "").split(":")
    if not user[0].isdigit():
        return []
    uid, gid = ctx.host_uid(int(user[0])), ctx.host_uid(int(user[1])) if len(user) > 1 and user[1].isdigit() else None
    out = []
    for m in meta.get("host_dirs") or []:
        with contextlib.suppress(OSError):
            st = os.stat(m["source"])
            if "system.posix_acl_access" in os.listxattr(m["source"]):
                continue
            shift = 6 if st.st_uid == uid else 3 if st.st_gid == gid else 0
            need = 0o5 if m.get("read_only") else 0o7
            if (st.st_mode >> shift) & need != need:
                out.append({"path": m["source"], "target": m["target"], "uid": uid, "read_only": bool(m.get("read_only"))})
    return out


def words(x: dict) -> str:
    return f"user {x['uid']}, as whom it runs on this server, may not {'read' if x['read_only'] else 'write to'} {x['path']}"


def remedy(x: dict) -> str:
    return f"chmod o+rx {x['path']}" if x["read_only"] else f"chown {x['uid']} {x['path']}"


def findings(p, ctx) -> list[dict]:
    if not ctx.conf.get("host_dirs"):
        return []
    out = []
    for app, env in p.all_active(ctx):
        act = ctx.active(app, env)
        spec = p.stored_spec(ctx, app, env, act["release"]) if act else None
        for x in closed(ctx, spec) if spec and spec.get("compose") else []:
            out.append(issues.finding("medium", f"{app}/{env} cannot use {x['path']}", [words(x), f"in the app it is {x['target']}"],
                                      [{"text": "The directory was made by root, or for the user's number inside the container", "confidence": "high"}],
                                      [issues.act(remedy(x), "changes-state", "and -R, when files in it are to be changed too")], subject=f"{app}/{env}"))
    return out
