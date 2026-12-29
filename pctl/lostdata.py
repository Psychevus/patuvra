"""Docker's directory without what was in it: its disk was not there when the server started, or somebody removed a volume.

Docker makes what it does not find. With its disk not mounted it begins in the empty directory below the mount point, as on a new
server, and everything here that makes what is missing helped it. On a lab server (R14-308) a push went live while the disk was away, with
a new volume and 0 orders instead of 3, and it was down when the disk was back; the backup of that night left the volumes out and did not
say so; the doctor sent the owner to put back from the backups what lay unharmed on a disk that nobody had mounted.

    look()       is this still the directory it was? Asked by root's own passes: the start of the server, the watchdog, each reconcile and
                 deploy. While it is another one they do nothing but look: no app is started, deployed or removed, and nothing is built
    refuse()     a deploy waits while a volume of the release that serves is gone that its backups have
    findings()   the one answer to it, first, for the doctor

Which directory it is, says the number that Docker writes into it when it is new (`engine-id`)."""
from __future__ import annotations

import contextlib
import json
import os
import re
from collections.abc import Callable
from pathlib import Path

import dockerdown
import issues
import safefs

STATE = "docker-data.json"                    # {"id", "away": {"since", "volumes", "disks", "mounted"}}, in the state directory
FSTAB, MOUNTS = Path("/etc/fstab"), Path("/proc/self/mountinfo")
BY_ITSELF = {"noauto", "x-systemd.automount"}                # not mounted at the start: that it is not says nothing
GONE = 'docs/runbooks/disaster-recovery.md, "Docker\'s data is gone"'
NAMED = 5


def identity() -> str | None:
    """The numbers of the directories Docker has used there: with userns-remap each range of ids has its own. None: nobody can say."""
    at, out = Path(dockerdown.home()), []
    for f in sorted([at / "engine-id", *at.glob("[0-9]*.[0-9]*/engine-id")]):
        with contextlib.suppress(OSError, ValueError):
            out.append(safefs.read_text(f).strip())
    return " ".join(out) or None


def _words(line: str) -> list[str]:
    return [re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), x) for x in line.split()]


def unmounted(path: str) -> list[str]:
    """Where a disk belongs that /etc/fstab names, and none is: at `path`, above it or inside it."""
    try:
        wanted = [w for x in safefs.read_text(FSTAB).splitlines() if len(w := _words(x)) >= 4 and not w[0].startswith("#")]
        there = {w[4] for x in safefs.read_text(MOUNTS).splitlines() if len(w := _words(x)) > 4}
    except (OSError, ValueError):
        return []
    at, out = os.path.realpath(path) + "/", []
    for _disk, where, kind, options, *_ in wanted:
        place = os.path.realpath(where)
        if where.startswith("/") and kind != "swap" and not BY_ITSELF & set(options.split(",")) and place not in there \
                and (at.startswith(place + "/") or f"{place}/".startswith(at)):
            out.append(where)
    return out


def wanted(p, ctx, of_services: Callable[[], list[str]]) -> set[str]:
    """The volumes of all that serves."""
    return {*of_services(), *(p.vol_name(app, env, v) for app, env in p.all_active(ctx) for v in _part(_serving(p, ctx, app, env), "compose", "volumes"))}


def _serving(p, ctx, app: str, env: str) -> dict:
    return p.stored_spec(ctx, app, env, (ctx.active(app, env) or {}).get("release", "-")) or {}


def _part(spec: dict, of: str, what: str):
    return (spec.get(of) or {}).get(what) or []


def missing(p, volumes) -> list[str] | None:
    """Those that Docker does not have. None: it does not say."""
    r = p.run(["docker", "volume", "ls", "-q"], check=False)
    return sorted(set(volumes) - set(r.stdout.split())) if r.returncode == 0 else None


def look(p, ctx, of_services: Callable[[], list[str]]) -> dict | None:
    """What is known of it while not one volume of what serves is here and Docker's directory is another one than before, else None.
    With the platform's lock. While it is the same directory this costs the reading of three small files."""
    f, me = ctx.state / STATE, identity()
    was, away = _noted(p, ctx)
    same = me == was
    if me is None or same and not away:
        return away
    want, disks = wanted(p, ctx, of_services), unmounted(dockerdown.home())
    if (gone := missing(p, want)) is None:
        return away
    if len(gone) < len(want) or not want and not (disks and was):
        p.write_atomic(f, json.dumps({"id": me}))       # there again; a new server, a restored one; or the owner puts one after the other back
        if away:
            ctx.event("host.docker_data_back", since=away.get("since"), volumes=len(want) - len(gone), missing=len(gone))
        return None
    if not (disks or was):                              # never seen before, and nothing speaks of a disk: each volume for itself
        return None
    rec = {"since": (away or {}).get("since") or p.iso(), "volumes": len(want), "disks": disks, "mounted": same}
    if rec != away:
        p.write_atomic(f, json.dumps({"id": was, "away": rec}))
    if not away:
        ctx.event("host.docker_data_away", ok=False, error=said(rec), volumes=len(want), disks=disks, next="pctl doctor")
    return rec


def _noted(p, ctx) -> tuple[str | None, dict | None]:
    """(the directory it was, what is known of one that is away). A record in the state directory may say anything (B-BROKER)."""
    rec = p.read_json(ctx.state / STATE, {})
    rec = rec if isinstance(rec, dict) else {}
    was, away = rec.get("id"), rec.get("away")
    if not isinstance(away, dict):
        away = None
    elif not isinstance(away.get("disks"), list) or not all(isinstance(x, str) for x in away["disks"]):
        away = {**away, "disks": []}
    return was if isinstance(was, str) and was else None, away


def known(p, ctx) -> dict | None:
    """What the last look wrote down, for those who may not look themselves."""
    return _noted(p, ctx)[1]


def why(p, ctx, answers: bool) -> str:
    """What keeps all of it down, in words, or nothing. The last look was at a Docker that ran: one that does not may wait for its disk."""
    away = (known(p, ctx) or {}) if answers else {"disks": unmounted(dockerdown.home())}
    return said(away) if away.get("disks") or "since" in away else ""


def said(away: dict) -> str:
    home = dockerdown.home()
    if away.get("mounted"):
        return f"the disk of Docker's directory {home} is there now, and Docker still works in the empty one that it began with"
    return f"Docker's directory {home} has nothing of this server's data: " + (
        f"/etc/fstab names a disk for {', '.join(away['disks'])}, and it is not mounted" if away.get("disks") else "it is another one than before")


def not_on_another_disk(p, ctx, what: str) -> None:
    """What is put back now would go where nobody finds it once the disk is here again."""
    away = known(p, ctx) or {}
    if disks := set(away.get("disks") or []) & set(unmounted(dockerdown.home())):
        raise p.PctlError(f"{said(away)}: {what} would be put on the wrong one",
                          hint=f"mount it and `reboot`; if it is gone for good, take its line for {', '.join(sorted(disks))} out of /etc/fstab")


def refuse(p, ctx, spec: dict) -> list[str]:
    """Before anything of a release is made. An app on a new volume in the place of its own begins anew, and nobody was told. Those that are
    gone and that no backup takes are named: they are made new, for want of anything else. A preview's volumes, and a copy of another
    environment's, are made new as at the first deploy."""
    app, env = spec["app"], spec["env"]
    if not ctx.active(app, env) or p.PREVIEW_RE.match(env) or spec["meta"].get("seed"):
        return []
    now = _serving(p, ctx, app, env)
    had = {p.vol_name(app, env, v): v for v in _part(now, "compose", "volumes") if v in _part(spec, "compose", "volumes")}
    gone = [had[x] for x in (missing(p, had) if had else None) or []]
    if kept := [v for v in gone if v in _part(now, "meta", "backup_volumes")]:
        name = f"{app}/{env}/{kept[0]}"
        raise p.PctlError(f"the volume {name} is not on this server any more: a deploy would begin with an empty one",
                          hint=f"pctl recovery files {name} --put-back   (as its last backup has it; --new for an empty one)")
    return gone


def ways() -> list[dict]:
    """How the disk is found, and what brings all of it back."""
    return [issues.act(f"findmnt -T {dockerdown.home()}; lsblk -f; grep -v '^#' /etc/fstab", "safe", "which disk it was, and whether this server sees it"),
            issues.act("reboot", "changes-state", "once the disk is attached and mounts: Docker starts with it, and everything comes back")]


def findings(p, ctx) -> list[dict]:
    away = known(p, ctx)
    if not away:
        return []
    text = said(away)
    return [issues.finding(
        "critical", "Docker's data is not on this server",
        [f"{text[0].upper()}{text[1:]} (since {away.get('since')})",
         (f"none of the {n} volumes of what serves is here. " if (n := away.get("volumes")) else "")
         + "Nothing is deployed meanwhile: it would begin on empty data, and be gone when the disk is back",
         f"only if the disk is gone for good: {GONE}"],
        [{"text": "The disk was not there when the server started. What is on it is unharmed: put nothing back from the backups before you have looked",
          "confidence": "high" if away.get("disks") else "medium"}], ways(), subject="docker-data")]
