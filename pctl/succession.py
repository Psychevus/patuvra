"""What a server needs that takes another one's place: a new server restored from the backups (hostrestore.py), a standby that
is promoted (standby.py). The files alone are not enough: the numbers of users differ between two machines, an app's
volume is recognised by its labels, and what was switched on there is not switched on here.

`there` is what the other server said of itself while it ran, in its recovery points (recovery.make_point) and, for a
standby, every 15 minutes (standbycare.facts): {"ids", "units", "remap_base", "files": {"volumes", "host_dirs"}}."""
from __future__ import annotations

import contextlib
import errno
import grp
import json
import os
import pwd
import re
import stat

import deepwalk

USERS = ("paas-broker", "paas-intake", "paas-names", "paas-ports", "paas-console", "paas-build", "paas-edge", "paas-tunnel", "paas-ops", "paas-deploy", "paas-admin")
REMAP_SPAN = 65536                  # the ids Docker's userns-remap gives the containers (dockremap's one range)
# what brings visitors here: a person turns it on when the old server is off, never the program
DOORS = {"paas-tunnel.service": "the tunnel: systemctl enable --now paas-tunnel.service   (its token is here)",
         "paas-ingress.service": "direct HTTPS: pctl ingress --apply   (opens 80 and 443 here, asks for the certificates again)",
         "paas-wg.service": "private access: pctl access enable   (the devices' keys are here; the address is new)"}


# ------------------------------------------------------------------------------------------ what a running server says of itself
def ids() -> dict:
    """The numbers of the platform's own users and groups: another server gives them others."""
    out = {}
    for n in USERS:
        with contextlib.suppress(KeyError):
            out[n] = pwd.getpwnam(n).pw_uid
        with contextlib.suppress(KeyError):
            out["group:" + n] = grp.getgrnam(n).gr_gid
    return out


def units(p) -> list[str]:
    """The platform's units that are switched on: its automation, and which doors are open."""
    r = p.run(["systemctl", "list-unit-files", "--state=enabled", "--plain", "--no-legend", "paas-*"], check=False)
    return sorted(ln.split()[0] for ln in (r.stdout or "").splitlines() if ln.split())


def remap(ctx):
    """Where Docker's remapped ids start on this server (None: no userns-remap), or "unknown" when daemon.json names a
    user /etc/subuid does not list (Docker does not start then either)."""
    try:
        return ctx.remap_base()
    except Exception:  # noqa: BLE001 - said as unknown: whoever takes over compares by hand
        return "unknown"


def volume_labels(p, names) -> dict:
    """{volume: its labels}: a volume made anew needs them (Compose asks whose it is)."""
    out = {}
    for v in names:
        r = p.run(["docker", "volume", "inspect", v], check=False)
        if r.returncode == 0:
            out[v] = json.loads(r.stdout)[0].get("Labels") or {}
    return out


# ------------------------------------------------------------------------------------------ the numbers of owners
def owner_shift(there: dict | None, ctx) -> dict:
    """How the numeric owners of the other server's volumes map onto this one. Under userns-remap a container's uid N is
    host uid base+N: with another base here (another /etc/subuid range), every file of a restored volume would belong
    to nobody in the containers. ``move``: (its base, this server's) when they differ; ``known``: False for a server
    that did not say (before 0.24)."""
    old = (there or {}).get("remap_base", "missing")
    here = remap(ctx)
    ok = lambda b: b is None or (isinstance(b, int) and not isinstance(b, bool) and b >= 0)
    if not ok(old) or not ok(here):
        return {"known": False, "primary": None if old == "missing" else old, "here": here, "move": None}
    return {"known": True, "primary": old, "here": here, "move": None if (old or 0) == (here or 0) else (old or 0, here or 0)}


def numbers(there: dict) -> tuple[dict, dict]:
    """{old uid: new uid}, {old gid: new gid} of the platform's own users."""
    here, users, groups = ids(), {}, {}
    for k, old in (there.get("ids") or {}).items():
        if isinstance(old, int) and k in here and here[k] != old:
            (groups if k.startswith("group:") else users)[old] = here[k]
    return users, groups


def renumber(root: str, users: dict, groups: dict, shift: tuple[int, int] | None, span: int = REMAP_SPAN) -> int:
    """Each entry below `root`, and itself, that belongs to one of these ids gets this machine's, and so does whoever its access list names. On
    descriptors, no link followed; set-id bits, which a change of owner clears, are put back. Returns how many entries changed."""
    import brokeraccess as acl
    if not users and not groups and not shift:
        return 0

    def new(i: int, table: dict) -> int:
        if shift and shift[0] <= i < shift[0] + span:
            return i - shift[0] + shift[1]
        return table.get(i, i)

    def named(at: str, kind: str) -> bool:
        try:
            was = acl.decode(os.getxattr(at, kind, follow_symlinks=False))
        except OSError as e:
            if e.errno in (errno.ENODATA, errno.EOPNOTSUPP):
                return False
            raise
        now = [(t, perm, new(i, users if t == acl.NAMED_USER else groups) if t in (acl.NAMED_USER, acl.NAMED_GROUP) else i) for t, perm, i in was]
        if now != was:
            os.setxattr(at, kind, acl.encode(now), follow_symlinks=False)
        return now != was

    def one(name: str, dfd: int) -> int:
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        listed = not stat.S_ISLNK(st.st_mode) and any([named(f"/proc/self/fd/{dfd}/{name}", k) for k in (acl.ACCESS, acl.DEFAULT)])
        u, g = new(st.st_uid, users), new(st.st_gid, groups)
        if (u, g) == (st.st_uid, st.st_gid):
            return int(listed)
        os.chown(name, u, g, dir_fd=dfd, follow_symlinks=False)
        if not stat.S_ISLNK(st.st_mode) and st.st_mode & (stat.S_ISUID | stat.S_ISGID):
            os.chmod(name, stat.S_IMODE(st.st_mode), dir_fd=dfd)
        return 1
    n = 0
    top = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        n += one(".", top)
    finally:
        os.close(top)
    for _base, dirs, files, dfd in deepwalk.walk(root):
        for name in dirs + files:
            n += one(name, dfd)
    return n


def own_trees(ctx, there: dict, roots) -> None:
    """The platform's own files, put in place from the other server, as this one's users and Bridge need them."""
    import brokeraccess
    users, groups = numbers(there)
    shift = owner_shift({"remap_base": there.get("remap_base", "missing")}, ctx)["move"]
    for x in roots:
        renumber(x, users, groups, shift)
    old = (there.get("ids") or {}).get("group:" + brokeraccess.USER)
    if old is not None and old != brokeraccess.gid():
        brokeraccess.forget(ctx, old)
    brokeraccess.apply(ctx)


# ------------------------------------------------------------------------------------------ volumes and units
def labels_of(name: str, there: dict) -> dict:
    """The labels of a volume made here: the other server's, or what its name says."""
    got = (((there.get("files") or {}).get("volumes") or {}).get(name)) or {}
    if not got and name.startswith("paas.") and name.count(".") >= 3:
        _, app, env, _v = name.split(".", 3)
        got = {"paas.app": app, "paas.env": env, "paas.backup": "true"}
    return got or {"paas.platform": "true", "paas.backup": "true"}


def _active(p, ctx):
    for app, env in p.all_active(ctx):
        yield app, env, p.stored_spec(ctx, app, env, (ctx.active(app, env) or {}).get("release", "-")) or {}


def images(p, ctx) -> list[str]:
    """What the live releases and the services run."""
    import imagegc
    import services
    return sorted({i for _, _, spec in _active(p, ctx) for i in imagegc.images_of(spec)} | {s["image"] for s in services.all_services(ctx) if s.get("image")})


def pull(p, ctx) -> list[str]:
    """The images the active releases need and this machine does not have. What cannot be had is named, with what makes it again."""
    import fetching
    import imagegc
    import standalone
    bad, silent = [], set()
    for app, env, spec in _active(p, ctx):
        for img in imagegc.images_of(spec):
            if p.run(["docker", "image", "inspect", img], check=False).returncode == 0:
                continue
            if why := fetching.fetch(p, img, silent):
                own = img.startswith(standalone.REGISTRY + "/")
                bad.append(f"{app}/{env}: {img.split('@')[0]} (" + (
                    f"it was in the old server's own registry and is not in these backups: {' '.join(made_again(p, ctx, app, img)).strip()}" if own
                    else why[-120:]) + ")")
    return bad


def made_again(p, ctx, app: str, img: str) -> tuple[str, str]:
    """An image of this server's own registry that is not there any more: (the command that puts it there again, or "", and what that does,
    or what a person does). The app's own table says whether it was built here, copied from another registry or uploaded."""
    auto = None
    with contextlib.suppress(p.PctlError, OSError):
        auto = p.load_paas(ctx.repo, app).get("autodeploy")
    if isinstance(auto, dict) and img.split("@")[0].split("/", 1)[-1] == app:
        if auto.get("build") == "server" or auto.get("image"):
            return f"pctl autodeploy run {app} --retry", f"{'builds' if auto.get('build') == 'server' else 'copies'} it again"
        return "", "run its workflow once more, which uploads it"
    return "", f"import {app} again, under this name" if "/import/" in img else "push it to this server's registry again"


def missing_volumes(p, ctx) -> list[str]:
    """What no backup takes nobody can bring back. Such a volume is made new and empty, as at the app's first deploy, and
    named: without it the app does not start at all. One that should be here, and is not, is left missing: that has to be seen."""
    import newvolumes
    out = []
    for app, env, spec in _active(p, ctx):
        kept, made = (spec.get("meta") or {}).get("backup_volumes") or [], []
        for v in (spec.get("compose") or {}).get("volumes") or {}:
            name = p.vol_name(app, env, v)
            if v not in kept and p.run(["docker", "volume", "inspect", name], check=False).returncode != 0:
                newvolumes.made(p, ctx, name)
                p.ensure_volume(name, {"paas.app": app, "paas.env": env, "paas.backup": "false"})
                made.append(f"{app}/{env}: {v}")
        if made:
            with contextlib.suppress(p.PctlError):          # its image is not here: the start says so
                newvolumes.hand_over(p, ctx, spec)
        out += made
    return out


def automation(there: dict) -> list[str]:
    return [u for u in there.get("units") or [] if re.fullmatch(r"paas-[a-z-]+\.(timer|path|socket)", str(u))
            and "standby" not in u and u != "paas-wg.socket"]


def open_tunnel(p, doors: list[str], log: list[str]) -> list[str]:
    """The other server says that it closed its own end of the tunnel: this one opens it, and visitors come here with no DNS changed.
    The doors that are still to be opened."""
    unit = "paas-tunnel.service"
    if DOORS[unit] not in doors:
        return doors
    p.run(["systemctl", "enable", "--now", unit], check=False, timeout=120)
    if p.run(["systemctl", "is-active", "--quiet", unit], check=False, timeout=15).returncode != 0:
        log.append("the tunnel did not start here: journalctl -u " + unit)
        return doors
    log.append("the tunnel is open here: visitors come to this server now")
    return [d for d in doors if d != DOORS[unit]]


def switch_on(p, there: dict) -> list[str]:
    """What the other server had switched on and this one has not: its automation, so that nobody has to remember
    `install.sh --finish`. Returns the doors it leaves to a person."""
    for u in automation(there):
        p.run(["systemctl", "enable", "--now", u], check=False, timeout=300)
    p.run(["systemctl", "start", "--no-block", "paas-audit.service"], check=False, timeout=60)      # Bridge shows this server's facts now, not in an hour
    return [DOORS[u] for u in there.get("units") or [] if u in DOORS]
