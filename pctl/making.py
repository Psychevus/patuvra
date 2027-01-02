"""What is being made and is not whole yet: a service on its way, the copy a drill proves, the engine a point-in-time restore
recovers in, the dumps of an import.

Each is written down before its first part exists and struck off when it is whole, or gone. Up to 0.26's own tests a run
that was killed in between left it for good: the same command refused ("the volume exists"), a drill's engine ran
on, a full copy of the data stayed on the disk and nothing named it. The next run of the same command takes it away first,
and so does every reconcile (`sweep`)."""
from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import safefs

DRILL = re.compile(r"paas-drill-([a-z][a-z0-9-]*)-[0-9a-f]{6}(?:-(?:init|config|restore))?")
"""What a drill of any release is called: those of 0.25 and before wrote nothing down."""

SOON = ("--health-start-period", "30s", "--health-start-interval", "1s")
"""For `docker run` of an engine or a part. Docker looks at a new container's health after one whole interval, and with these every second until it
is well. A database that answered at once held the next one and every app behind it up for ten seconds, when all of them had to start (R14-312)."""


class Stays(Exception):
    """Something could not be removed."""


def _dir(ctx) -> Path:
    import jobs
    return jobs.mirror_dir(ctx)


def note(ctx, what: str, name: str) -> Path:
    return _dir(ctx) / f"making-{what}-{name}.json"


def unfinished(ctx, what: str, name: str) -> dict | None:
    """What was begun and did not end, or None."""
    try:
        rec = safefs.load_json(note(ctx, what, name))
    except (FileNotFoundError, PermissionError):    # Bridge's broker may not look: root tells it (attention.ROOT_SEES)
        return None
    except (OSError, ValueError):
        return {}
    return rec if isinstance(rec, dict) else {}


def begin(p, ctx, what: str, name: str, lock: str, unless: str = "", **parts: list[str]) -> None:
    """`parts`: containers, volumes, networks, dirs (a path, or a pattern of one), and while_empty: volumes that are only taken away
    with nothing in them. `unless`: a file that, once it is there, says that what was made is somebody's now, and no sweep's. Called with
    `lock` held."""
    undo(p, ctx, what, name)
    import jobs
    jobs.make_ledger(ctx)
    p.write_atomic(note(ctx, what, name), json.dumps({"ts": p.iso(), "what": what, "name": name, "lock": lock, "unless": unless, **parts}))


def done(ctx, what: str, name: str) -> None:
    note(ctx, what, name).unlink(missing_ok=True)


def settle(p) -> None:
    """What was copied is on the disk before anything says that it is whole. `cp`, `tar` and restic do not wait for that: a
    power cut within half a minute left files that were there and empty, beside a note, or none, that called them whole."""
    p.run(["sync"], timeout=1800)


def undo(p, ctx, what: str, name: str) -> list[str]:
    """All of it gone, then its note; what stays (Stays) is still written down, and tried again."""
    rec = unfinished(ctx, what, name)
    if rec is None:
        return []
    volumes = [*(rec.get("volumes") or []), *(v for v in rec.get("while_empty") or [] if _nothing_in(p, v))]
    gone = remove(p, rec.get("containers") or [], volumes, rec.get("networks") or [])
    for pat in rec.get("dirs") or []:
        base = Path(pat)
        for d in sorted(base.parent.glob(base.name)):
            if d.is_dir() and not d.is_symlink() and d.lstat().st_uid == os.geteuid():
                shutil.rmtree(d, ignore_errors=True)
                gone.append(str(d))
    done(ctx, what, name)
    return gone


def _nothing_in(p, volume: str) -> bool:
    r = p.run(["docker", "volume", "inspect", "-f", "{{.Mountpoint}}", volume], check=False)
    return r.returncode == 0 and not os.listdir(r.stdout.strip())


def remove(p, containers: list[str], volumes: list[str], networks: list[str] = ()) -> list[str]:
    """Those containers, and every other one that holds one of the volumes: a step of its own (`docker run --rm`) goes on
    after the run that started it was killed, and Docker keeps a volume that is in use."""
    gone = []

    def there(kind: str, x: str) -> bool:
        return p.run(["docker", kind, "inspect", x], check=False).returncode == 0
    for c in containers:
        if there("container", c):
            p.run(["docker", "rm", "-f", "-v", c], check=False)
            gone.append(c)
    for v in (v for v in volumes if there("volume", v)):
        for _ in range(5):
            if users := p.run(["docker", "ps", "-aq", "--no-trunc", "--filter", f"volume={v}"], check=False).stdout.split():
                p.run(["docker", "rm", "-f", "-v", *users], check=False)
            r = p.run(["docker", "volume", "rm", v], check=False)
            if r.returncode == 0 or not there("volume", v):
                gone.append(v)
                break
            time.sleep(1)
        else:
            raise Stays(f"volume {v} cannot be removed: {(r.stderr or '').strip()[-200:]}")
    for n in networks:
        if there("network", n):
            p.run(["docker", "network", "rm", n], check=False)
            gone.append(n)
    return gone


def subnet(cidr: str) -> list[str]:
    """How the network of a service is made. The addresses below .128 are its own, for the parts that everybody finds under theirs: Docker
    gives none of them to a container that starts, but the ones above (room for 127 at the same time)."""
    return ["--subnet", cidr, "--gateway", cidr.replace(".0/24", ".1"), "--ip-range", cidr.replace(".0/24", ".128/25")]


@contextlib.contextmanager
def way(p, container: str, addresses: dict[str, str | None]) -> Iterator[None]:
    """While `container` starts, whoever else has one of its addresses ({network: address}) is out of that network, and gets another one
    afterwards. Docker gives a container that starts the lowest address that is free. In a network that was made up to 0.26, and has eight
    others, that is the one of a part of the service that is away just then, which could not start any more ("Address already in use") until
    a person found who had it (R14-258). A run that is killed in between leaves it to the watchdog to bring them back (cutoff.py)."""
    out: list[tuple[str, str, list[str]]] = []

    def look(*what: str) -> dict:
        with contextlib.suppress(ValueError, LookupError):               # not there: nobody is in it, and Docker has nothing to say of it
            return json.loads(p.run(["docker", *what], check=False).stdout)[0]
        return {}
    for net, address in ((n, a) for n, a in addresses.items() if a):
        there = look("network", "inspect", net).get("Containers") or {}
        for name in sorted(c["Name"] for c in there.values() if c["Name"] != container and c["IPv4Address"].partition("/")[0] == address):
            at = look("inspect", name).get("NetworkSettings", {}).get("Networks", {}).get(net) or {}
            out.append((net, name, at.get("Aliases") or []))
            p.run(["docker", "network", "disconnect", net, name], check=False)
    try:
        yield
    finally:
        for net, name, aliases in out:
            p.run(["docker", "network", "connect", *(w for a in aliases for w in ("--alias", a)), net, name], check=False)


_NO_NETWORK = re.compile(r"network \S+ not found")


def started(p, container: str) -> bool:
    """`docker start`. False: Docker cannot start it any more, so it was removed and has to be made anew; what it kept is in volumes. A
    container has the number of its network, not the name: `docker network prune` takes that of one that is stopped, and a Docker whose own
    records are lost has none. Up to 0.26 every start ended there, "network ... not found", until a person removed the container."""
    try:
        p.run(["docker", "start", container])
    except p.PctlError as e:
        if not _NO_NETWORK.search(str(e)):
            raise
        p.run(["docker", "rm", container])
        return False
    return True


TAKEN = re.compile(r'The container name \\?"/?([a-zA-Z0-9][a-zA-Z0-9_.-]*)\\?" is already in use by container \\?"([0-9a-f]{12,64})')
STILL = 30                  # seconds that Docker may still be at work on a container that nobody waits for any more


def gives_way(run, name: str, said: str, end: float) -> bool:
    """Docker `said` that this name is taken: is it worth asking once more? A `docker run` that is killed leaves Docker at work on its container, and for
    that moment the name is taken and nobody is shown by whom: whoever looked first saw nothing there, and the same command, given again, failed
    (R15-123). It comes, made and never started: then it goes. One that runs or ever did is somebody's, and stays. `run(cmd, check=False)` asks Docker."""
    m = TAKEN.search(said or "")
    if not m or m[1] != name or time.monotonic() >= end:
        return False
    its = run(["docker", "inspect", "-f", "{{.State.Status}}", m[2]], check=False)
    if its.returncode:
        time.sleep(0.2)
        return True
    return its.stdout.strip() == "created" and run(["docker", "rm", "-v", m[2]], check=False).returncode == 0


def named(p, cmd: list[str], **kw) -> subprocess.CompletedProcess:
    """`p.run` of a `docker run` or `docker create` with a --name: every one goes this way (test_making.py)."""
    name, end = next((b for a, b in zip(cmd, cmd[1:]) if a == "--name"), ""), time.monotonic() + STILL
    while True:
        try:
            r = p.run(cmd, **kw)
        except p.PctlError as e:
            if not gives_way(p.run, name, str(e), end):
                raise
        else:
            if not r.returncode or not gives_way(p.run, name, r.stderr, end):
                return r


def sweep(p, ctx) -> list[str]:
    """What a run that was killed left. One that is still at work holds its lock, and keeps what is its own."""
    out = []
    base = _dir(ctx)
    for f in sorted(base.glob("making-*.json")) if base.is_dir() else []:
        rec = {}
        with contextlib.suppress(OSError, ValueError):
            rec = safefs.load_json(f)
        if not (isinstance(rec, dict) and rec.get("lock") and f == note(ctx, str(rec.get("what")), str(rec.get("name")))):
            continue
        with contextlib.suppress(BlockingIOError, Stays), p.locked(ctx, rec["lock"], blocking=False):
            if not (rec.get("unless") and os.path.lexists(rec["unless"])):
                out += undo(p, ctx, rec["what"], rec["name"])
    return out + _drills(p, ctx)


def _drills(p, ctx) -> list[str]:
    """Drills nothing was written down for (0.25 and before)."""
    out, old = [], {}
    for kind, cmd in (("c", ["docker", "ps", "-a", "--format", "{{.Names}}"]), ("v", ["docker", "volume", "ls", "-q"])):
        for x in p.run([*cmd, "--filter", "label=paas.drill=true"], check=False).stdout.split():
            if m := DRILL.fullmatch(x):
                old.setdefault(m[1], {"c": [], "v": []})[kind].append(x)
    for name, x in old.items():
        with contextlib.suppress(BlockingIOError, Stays), p.locked(ctx, f"service-{name}", blocking=False):
            out += remove(p, x["c"], x["v"])
    return out
