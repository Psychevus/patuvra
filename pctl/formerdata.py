"""What a data service held before its backup was put in its place (`pctl service restore NAME --replace`).

A damaged database still has a volume, and a restore writes over none. Up to 0.26 every documented way on from there was
refused: the service could not be stopped (apps use it, and the backup before a stop failed), so its volume could not be
removed, so the restore said that it exists. Now what is there moves into a volume of its own, by name and at once,
whatever it weighs. It stays until its owner removes it (the doctor says that it is there), and `pctl service restore
NAME --kept` puts it back.

The restore's note (svcrestore.note_path) has the plan before anything moves: "aside" {volume: where its files go}, "set_aside"
once they are there, and for the way back "from" {volume: where its files are}. Each step can be done again after it was
cut off."""
from __future__ import annotations

import datetime as dt
import json
import os
import shutil

import making

BEFORE, OF = "paas.before-restore", "paas.before-restore-of"
ROOM = 1 << 30                                             # what stays free for everybody else while both are there


def names(p, volumes: list[str]) -> dict[str, str]:
    """{volume: a name nobody has yet, for what it holds now}."""
    at = dt.datetime.now(dt.timezone.utc)
    while True:
        out = {v: f"{v}-before-{at.strftime('%Y%m%dt%H%M%Sz')}" for v in volumes}
        if all(_where(p, x) is None for x in out.values()):
            return out
        at += dt.timedelta(seconds=1)


def kept(p, service: str) -> list[dict]:
    """[{"ts": when it was set aside, "volumes": {the service's volume: where its files are now}}], the newest first."""
    at: dict[str, dict] = {}
    r = p.run(["docker", "volume", "ls", "--filter", f"label={BEFORE}", "--filter", f"label=paas.service-name={service}", "--format",
               f'{{{{.Name}}}}\t{{{{.Label "{BEFORE}"}}}}\t{{{{.Label "{OF}"}}}}'], check=False)
    for row in (r.stdout or "").splitlines():
        v, ts, of = (row.split("\t") + ["", ""])[:3]
        if ts and of:
            at.setdefault(ts, {})[of] = v
    return [{"ts": ts, "volumes": at[ts]} for ts in sorted(at, reverse=True)]


def _where(p, volume: str) -> str | None:
    r = p.run(["docker", "volume", "inspect", volume], check=False)
    return json.loads(r.stdout)[0]["Mountpoint"] if r.returncode == 0 else None


def no_room(p, volumes: list[str]) -> str | None:
    """Both stay on the disk until the owner removes the older one: a restore that fills it would stop every other app."""
    at = [m for v in volumes if (m := _where(p, v))]
    need, free = sum(p.tree_bytes(m) for m in at), min((shutil.disk_usage(m).free for m in at), default=0)
    return None if not at or free > need + ROOM else f"what is there now takes {p.fmt_bytes(need)} and is kept, and the disk has {p.fmt_bytes(free)} free"


def _move(p, frm: str, to: str, labels: list[str]) -> None:
    src = _where(p, frm)
    if src is None:                                        # it is all over there: a run that was cut off had come that far
        return
    p.run(["docker", "volume", "create", *labels, to])     # one that is there already stays as it is
    dst, own = _where(p, to), os.stat(src)
    for n in os.listdir(src):
        os.rename(os.path.join(src, n), os.path.join(dst, n))
    os.chown(dst, own.st_uid, own.st_gid)
    os.chmod(dst, own.st_mode & 0o7777)


def set_aside(p, svc: dict, plan: dict[str, str], ts: str) -> None:
    """The service is down by now (svcrestore._set_aside): its files move."""
    for v, to in plan.items():
        _move(p, v, to, ["--label", "paas.platform=true", "--label", f"paas.service-name={svc['name']}", "--label", f"{BEFORE}={ts}",
                         "--label", f"{OF}={v}"])


def put_back(p, plan: dict[str, str], labels: list[str]) -> None:
    """`plan` {the service's volume: where its files are}: the files into the volume again, and the emptied one goes."""
    for v, frm in plan.items():
        if _where(p, frm) is not None:
            _move(p, frm, v, labels)
            making.remove(p, [], [frm])


def findings(p, svc: dict) -> list[dict]:
    """In no backup, on the disk, and a copy of everything the service held: its owner decides when it goes."""
    return [{"severity": "low", "title": f"what {svc['name']} held before its restore of {x['ts']} is still kept",
             "observations": sorted(x["volumes"].values()), "why": "It takes room and is in no backup. Once nobody needs it, remove it.",
             "action": f"docker volume rm {' '.join(sorted(x['volumes'].values()))}   (to put it back instead: pctl service restore {svc['name']} --kept)"}
            for x in kept(p, svc["name"])]
