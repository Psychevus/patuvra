"""What the platform has to know of an app's own compose.yaml, beside the rules it is checked by (manifest.check_policy): which of its parts do one
thing and end, and what they mount at a place where the platform would mount something too. It is given as Compose itself writes it (`config`)."""
from __future__ import annotations

import posixpath


def once(compose: dict) -> set[str]:
    """The parts of an app that do one thing and end, as a `migrate` beside the web does: another one waits for its end (`depends_on` with
    `condition: service_completed_successfully`). Compose has no other sign of them, and goes by the same one in `up --wait`."""
    services = compose.get("services") or {}
    return {n for s in services.values() if isinstance(deps := s.get("depends_on"), dict)
            for n, how in deps.items() if n in services and isinstance(how, dict) and how.get("condition") == "service_completed_successfully"}


INITS = {"tini", "tini-static", "dumb-init", "catatonit", "docker-init", "my_init", "s6-svscan"}


def own_init(*started: list) -> str:
    """The init that this image brings itself, by the first words of its entrypoint and of its command, or "". The platform puts a small one before every
    program (releasespec), and an image's own then is no longer process 1: s6-overlay, in all images of linuxserver.io and serversideup, ends at once
    (R14-275)."""
    for words in started:
        first = str((words or [""])[0])
        if first in ("/init", "/sbin/init") or posixpath.basename(first) in INITS:
            return first
    return ""


OF_SERVICES = "paas-svc-"                         # what the name of each data service's own network begins with (services.py)


def network(project: str, name: str, closed: bool) -> str:
    """What Docker calls the network `name` of an app's own file. `closed`: it has no way out (`egress = "none"`, or `internal: true` in the file).

    Docker looks for a name in the networks of the container that asks, one after the other: those with a way out first, then the closed ones by
    their own names. The network of a data service is closed, and the parts of every app that uses it answer to theirs there: the worker of a
    sealed staging whose project comes later in the alphabet asked for its `web` there first, and got the `web` of production and of every
    other app as well (up to 0.26, R14-257). A digit comes before every letter."""
    plain = f"{project}_{name}"
    return f"0.{plain}" if closed and plain > OF_SERVICES else plain


def _label(s: dict) -> tuple[str, str]:
    host, _, domain = str(s.get("hostname") or "").strip(".").partition(".")
    return host, domain


def called(s: dict) -> dict:
    """What a container is told of its own name. Docker answers for `hostname` in every network of the container, also in that of a data service,
    where the parts of other apps ask as well: `hostname: pay.example.org` in one app took that name from the outside for all the others (up to
    0.26, R14-260). It answers for the first label alone when the rest is the `domainname`, and inside both are read together as before."""
    host, domain = _label(s)
    return {"hostname": host, "domainname": domain} if host and domain else {}


def names(s: dict, net: str) -> list[str]:
    """What this service is found under in the network `net` of its own app, beside its name: its aliases there, and a whole `hostname`."""
    at = (s.get("networks") or {}) if isinstance(s.get("networks"), dict) else {}
    return list(dict.fromkeys([*((at.get(net) or {}).get("aliases") or []), *([s["hostname"].strip(".")] if called(s) else [])]))


TMP, TMP_SIZE = "/tmp", "size=64m"               # what an app gets there, in memory, unless its own file says something else


def _tmpfs(s: dict) -> list[str]:
    t = s.get("tmpfs") or []
    return [t] if isinstance(t, str) else [str(x) for x in t]


def places(s: dict) -> list[str]:
    """Where the app's own file mounts something in this service. Compose refuses a second mount in one of these."""
    return [posixpath.normpath(x) for x in (*(t.partition(":")[0] for t in _tmpfs(s)),
                                            *(str(v.get("target")) for v in s.get("volumes") or [] if isinstance(v, dict)))]


def held_by(entry: str, user: str) -> str:
    """An entry of `tmpfs:` for this user, "uid:gid". What is mounted gets the owner and mode of the folder that the image has there, mostly root's;
    /tmp and /dev/shm are everybody's."""
    at, _, how = entry.partition(":")
    if posixpath.normpath(at) in (TMP, "/dev/shm"):
        return entry
    uid, _, gid = user.partition(":")
    return f"{at}:" + ",".join([*(x for x in how.split(",") if x and not x.startswith(("uid=", "gid="))), f"uid={uid}", f"gid={gid or uid}"])


def _sized(entry: str) -> str:
    at, _, options = entry.partition(":")
    return entry if posixpath.normpath(at) != TMP or "size=" in options else f"{TMP}:{options}{',' if options else ''}{TMP_SIZE}"


def _in_memory(s: dict) -> list[str]:
    user = str(s.get("user") or "")
    return [t if not user or ":uid=" in t or ",uid=" in t else held_by(t, user) for t in map(_sized, _tmpfs(s))]


def composed(compose: dict) -> dict:
    """The app's file as Compose reads it, beside the override: a /tmp of its own that names no size has the platform's. Else it is half of the
    server's memory, and an app that fills it is killed for its own instead of being told that there is no room. Another folder kept in memory is the
    service's to write in, as a volume is, unless the file says whose it is: no service runs as root here, and that one's it was (R14-284)."""
    return {**compose, "services": {n: {**s, "tmpfs": _in_memory(s)} if s.get("tmpfs") else s for n, s in (compose.get("services") or {}).items()}}
