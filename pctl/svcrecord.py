"""A data service's record, a second time on the disk.

A database is there for the platform as long as `services/NAME/service.json` can be read. Damaged (a disk that fails, an edit
by hand, a copy that was cut off), the service was left out everywhere without a word: `pctl service list` said there was
none, the watchdog did not start it again, and, measured, every backup since then ended well without its data. What the
record says is nowhere else in one piece, so root keeps a copy of its own beside its other ledgers. A reader takes the copy
when the record itself cannot be read, and the watchdog writes the record again. One that can be read and says what pctl
never writes stays refused: that is no damage. Where neither can be used, the backup fails and the doctor says so.

    write(p, ctx, svc)       the record, and what somebody else wrote into it since `svc` was read (services.save)
    keep(p, ctx, svc)        the copy, written after the record
    read(ctx, f, name)       the record as it stands in the file, or the copy
    forget(ctx, name)        the service was deleted
    settle(p, ctx)           root, once a minute: a damaged record is written again, a copy that is behind follows
    unusable(S, ctx)         {name: why} of the services whose record nobody can use
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import clock
import safefs


def _copies(ctx) -> Path:
    import jobs
    return jobs.mirror_dir(ctx) / "services"


def _record(ctx, name: str) -> Path:
    return ctx.state / "services" / name / "service.json"


def _load(f: Path) -> dict | None:
    """None: not there, not readable for this user, or damaged."""
    try:
        d = safefs.load_json(f)
    except (OSError, ValueError):
        return None
    return d if isinstance(d, dict) and d else None


_NONE = object()


class Record(dict):
    """A record as it was read. It remembers how it was: so what its holder changed is told from what somebody else has written since."""

    def __init__(self, was: dict) -> None:
        super().__init__(was)
        self.seen()

    def seen(self) -> None:
        self.was = json.loads(json.dumps(self))


def merged(was: dict, mine: dict, now: dict) -> dict:
    """What `now` says, with every change that leads from `was` to `mine`."""
    out = {}
    for k in [*now, *(k for k in mine if k not in now)]:
        a, b, c = (d.get(k, _NONE) for d in (was, mine, now))
        got = merged(a, b, c) if all(isinstance(x, dict) for x in (a, b, c)) else c if a == b else b
        if got is not _NONE:
            out[k] = got
    return out


def write(p, ctx, svc: dict) -> None:
    """A backup reads the record, dumps for an hour and writes it; a deploy that seeds a database takes as long. Up to 0.27 the last one to write took
    the other's changes away: a database bound meanwhile, more memory, point-in-time recovery, whose a Supabase plane is (R15-95). A service that
    was deleted meanwhile has no record any more, and gets none."""
    f, read_before = _record(ctx, svc["name"]), isinstance(svc, Record)
    if read_before and not f.exists():
        return
    f.parent.mkdir(parents=True, exist_ok=True)
    with p.flocked(f.with_name(".service.lock")):
        now = _load(f) if read_before else None
        new = merged(svc.was, svc, now) if now else svc
        p.write_atomic(f, json.dumps(new, indent=1))
        keep(p, ctx, new)
    if read_before:
        svc.seen()


def keep(p, ctx, svc: dict) -> None:
    if os.geteuid() == 0 and os.environ.get("PAAS_SANDBOXED") != "1":        # not the broker, whose copy it could not be
        import jobs
        jobs.make_ledger(ctx, _copies(ctx).name)
        p.write_atomic(_copies(ctx) / f"{svc['name']}.json", json.dumps(svc, indent=1))


def peek(ctx, name: str) -> dict:
    """What the record says, {} when nobody can tell: for readers that check nothing and skip what they do not know."""
    return _load(_record(ctx, name)) or _load(_copies(ctx) / f"{name}.json") or {}


def read(ctx, f: Path, name: str) -> dict:
    return _load(f) or _load(_copies(ctx) / f"{name}.json") or safefs.load_json(f)          # the last one: to say what is wrong


def forget(ctx, name: str) -> None:
    (_copies(ctx) / f"{name}.json").unlink(missing_ok=True)


def settle(p, ctx) -> list[str]:
    import making
    out, base = [], ctx.state / "services"
    names = {d.name for d in base.iterdir() if d.is_dir() and not d.name.startswith(".")} if base.is_dir() else set()
    for f in sorted(_copies(ctx).glob("*.json")) if _copies(ctx).is_dir() else []:
        if f.name[:-5] not in names:                 # deleted by a run that was cut off right after
            f.unlink()
    for name in sorted(names):
        f, copy = _record(ctx, name), _load(_copies(ctx) / f"{name}.json")
        here = _load(f)
        if here is not None and here != copy and here.get("name") == name:
            keep(p, ctx, here)
        elif here is None and copy is not None and making.unfinished(ctx, "create", name) is None:
            p.write_atomic(f, json.dumps(copy, indent=1))
            ctx.event("service.record_rebuilt", service=name)
            out.append(f"service {name}: its record was damaged and is written again")
    return out


def unusable(S, ctx) -> dict[str, str]:
    out, base = {}, ctx.state / "services"
    for f in sorted(base.glob("*/service.json")) if base.is_dir() else []:
        name = f.parent.name
        if not name.startswith("."):
            try:
                S.load(ctx, name)
            except (S.ServiceError, ValueError, OSError) as e:
                out[name] = str(e)
    return out


DUMP_STALE_H = 30            # a nightly dump older than this missed a night


def dump_age_h(p, svc: dict) -> float | None:
    """Hours since the last complete dump of a service; since it was made, when there is none; None: not known."""
    last = svc.get("last_backup") if isinstance(svc.get("last_backup"), dict) else {}
    got = clock.age_h(last.get("ts"), p.now()) if (last or {}).get("ok") else None
    return got if got is not None else clock.age_h(svc.get("created"), p.now())
