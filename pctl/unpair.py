"""The end of a pair of servers (`pctl standby unpair`; docs/standby.md, "Ending a pair").

On the primary: nothing is copied any more, and the key goes that could write on the other server. On a standby that waits: the copy goes
that it holds of the other server, keys and data, with everything that kept it warm; what is left is a server with nothing on it.
Neither of them can speak for the other: the answer says what is left to do there. What a server's own apps serve is not touched."""
from __future__ import annotations

import contextlib
import json
import shutil
from pathlib import Path

import fencing
import safefs
import standby
import standbycare
from words import plural

WORD = "UNPAIR"


def end(p, ctx, confirm: str, force: bool = False, incoming: Path | None = None, authorized: Path = Path("/root/.ssh/authorized_keys"),
        beat=None) -> dict:
    """`beat` stands for standby.beat in the tests."""
    incoming = incoming or standby.INCOMING
    ships, waits = standby.conf_path(ctx).exists() or (standby.key_dir(ctx) / "id_ed25519").exists(), standby.waiting(incoming)
    if not ships and not waits:
        raise standby.StandbyError("this server is in no pair" + (": it took over from the other one, and is a server of its own"
                                                                  if standby.promotion(incoming) else ""))
    if confirm != WORD:
        raise standby.StandbyError(
            ("this server would copy nothing to its standby any more, and lose the key it does that with" if ships else
             "this server would delete what it holds of the other one (its databases, files and keys)") + f". Type {WORD} to confirm "
            f"(--confirm {WORD})")
    done = {**(_primary(p, ctx, beat or standby.beat) if ships else {}), **(_standby(p, ctx, force, incoming, authorized) if waits else {})}
    ctx.event("standby.unpaired", role="primary" if ships else "standby", **({"host": done["host"]} if done.get("host") else {}))
    return done


def _primary(p, ctx, beat) -> dict:
    conf = standby.load_conf(ctx) or {}
    said = beat(p, ctx, ended=True) if conf else {}          # its last word: that server is not to take the silence for a loss
    if said.get("took_over"):
        raise standby.StandbyError("the standby answers that it took over: it serves now, and this server's data is the older copy. There is no "
                                   "pair to end here, but a server to replace (docs/standby.md, \"After a takeover\")")
    if fencing.fenced_path(ctx).exists():
        raise standby.StandbyError("this server is fenced: its apps and databases are stopped. First pctl standby unfence (docs/standby.md, "
                                   "\"Fencing\"), then this")
    with contextlib.suppress(FileNotFoundError):     # first: from here on this server is in no pair, and has no lease
        standby.conf_path(ctx).unlink()
    shutil.rmtree(standby.key_dir(ctx), ignore_errors=True)
    for f in (ctx.state / "standby" / "ship.json", fencing.lease_path(ctx)):
        f.unlink(missing_ok=True)
    host = conf.get("host")
    return {"was": "primary", "host": host, "note": f"nothing is copied to {host or 'the standby'} any more. It still holds everything this server "
            "had, keys included: there sudo pctl standby unpair, or delete that server" + (
                "" if said.get("heartbeat") else f". {host} did not answer: a standby that took over meanwhile would serve the same names beside "
                "this server, so be sure that it is off or gone" if host else "")}


def _standby(p, ctx, force: bool, incoming: Path, authorized: Path) -> dict:
    age = standby.heartbeat_age(incoming)
    if age is not None and age >= standbycare.SILENT and not force and not (standby.heartbeat(incoming) or {}).get("ended"):
        raise standby.StandbyError(f"the other server was heard from {plural(round(age / 60), 'minute')} ago: what is here may be the newest copy "
                                   "of it there is. If it is lost: pctl standby promote --plan. If this copy is not needed: --force")
    if authorized.exists():                          # first: nothing arrives from here on
        lines = safefs.read_text(authorized).splitlines()
        p.write_atomic(authorized, "".join(f"{ln}\n" for ln in lines if not ln.rstrip().endswith(" paas-standby")), mode=0o600)
    p.run(["systemctl", "disable", "--now", standbycare.TIMER], check=False, timeout=60)
    names = p.run(["docker", "volume", "ls", "-q", "--filter", "label=paas.standby=true"]).stdout.split()
    warm = sorted({json.loads(p.run(["docker", "volume", "inspect", v]).stdout)[0]["Labels"]["paas.service-name"] for v in names})
    for name in warm:
        standby.discard(p, name)
    fencing.set_fence_command(p, ctx, [])
    for f in ("engines.json", "images.json", "observed.json", "told.json"):
        (incoming.parent / f).unlink(missing_ok=True)
    shutil.rmtree(incoming)                          # last: as long as it is there, this server is a standby, and this can be run again
    return {"was": "standby", "databases": warm, "note": "the copy of the other server is gone, and this one is a server with nothing on it: pctl "
            "guide. On the other server, if it still ships here: sudo pctl standby unpair"}
