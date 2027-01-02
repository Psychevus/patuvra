"""A data service that should run and has no running container: the watchdog starts it, as it does with an app's.

Docker's restart policy brings back an engine that crashed. It does not bring back one that the platform itself had stopped
or removed to make it anew (an update, point-in-time recovery switched on, another setting) when that run was killed before
the new one started: up to 0.26's own tests the database stayed down until the next boot or a person. The same is true of one
whose restore was cut off (`restores`)."""
from __future__ import annotations

import contextlib

import clock

TRIES, WINDOW, WAIT_S = 3, 3600, 90


def look(p) -> dict[str, tuple[str, list[str]]] | None:
    """{container: (its state, the networks it is in)}; None: Docker did not say."""
    r = p.run(["docker", "ps", "-a", "--no-trunc", "--format", "{{.Names}}\t{{.State}}\t{{.Networks}}"], check=False)
    return None if r.returncode else {w[0]: (w[1], w[2].split(",")) for x in r.stdout.splitlines() if len(w := x.split("\t")) == 3}


def gone(seen: dict | None, names) -> list[str]:
    """Those Docker says are not there, or not running and not about to. No answer from Docker is no such word."""
    return [] if seen is None else [n for n in names if seen.get(n, ("gone",))[0] in ("gone", "exited", "created", "dead")]


def apart(seen: dict | None, svc: dict, names) -> list[str]:
    """Those that run outside of the service's network: healthy, and no app reaches them (cutoff.py)."""
    return [n for n in names if (got := (seen or {}).get(n)) and got[0] == "running" and svc["network"] not in got[1]]


def unfed(ctx, svc: dict, seen: dict | None, names) -> list[str]:
    """Those that start and end again and again because the files they are given in memory are not there: Docker started before they were written, at a
    start of the server under a release that did not know this service, or when writing them had failed (R15-87)."""
    if svc["kind"] not in ("s3", "supabase"):
        return []
    import objectstore
    import supabase
    if (objectstore if svc["kind"] == "s3" else supabase).fed(ctx, svc):
        return []
    return [n for n in names if (seen or {}).get(n, ("",))[0] == "restarting"]


def parts(S, svc: dict) -> dict[str, str]:
    """{container: its address}"""
    if svc["kind"] != "supabase":
        return {svc["container"]: svc.get("ip") or ""}
    import supabase
    return {svc["container"]: svc["ip"], **{supabase.cname(svc, c): supabase.component_ip(svc, c) for c in svc.get("components") or []}}


def restores(p, ctx) -> list[str]:
    """A restore whose own process is gone is brought to its end, three times an hour at most: when it was tried is in its note. Not the
    one of a service that held nothing before, nor one whose note cannot be read: that is a person's to say, and the doctor asks them. Called
    without the platform's lock: the end of a restore takes it, and those who have it wait for no service's."""
    import services as S
    import svcrestore
    out: list[str] = []
    if p.fenced_now(ctx):
        return out
    for svc in S.all_services(ctx):
        name = svc["name"]
        if not _ends(svcrestore.unfinished(ctx, name)):
            continue
        with contextlib.suppress(BlockingIOError), p.locked(ctx, "services", blocking=False), p.locked(ctx, f"service-{name}", blocking=False):
            note, svc = svcrestore.unfinished(ctx, name), S.load(ctx, name)        # its run had the locks until now: is it still there?
            tried = [t for t in (note or {}).get("tried") or [] if clock.within(t, WINDOW, p.now())]
            if not svc or not _ends(note) or len(tried) >= TRIES:
                continue
            note = {**note, "tried": [*tried, p.now()]}
            svcrestore.write_note(p, ctx, name, note)
            try:
                out.append(f"service {name}: {svcrestore.settle(S, p, ctx, svc, note)}")
            except Exception as e:  # noqa: BLE001 - one service must not keep the watchdog from the others and the apps
                out.append(f"service {name}: its restore was cut off and could not be ended: {p.redact(str(e))[:160]}")
    return out


def _ends(note: dict | None) -> bool:
    return bool(note and (note.get("whole") or note.get("from") or note.get("aside")))


def _somebodys(p, ctx, name: str) -> bool:
    """Its creation or its restore was cut off: half of a database never starts. The command ends it (the doctor names it), or `restores`."""
    import making
    import svcrestore
    return making.unfinished(ctx, "create", name) is not None or svcrestore.unfinished(ctx, name) is not None


def ready(p, ctx, name: str) -> bool | None:
    """An app that starts now finds it: its restore has ended, and all of it runs. None: there is no such service."""
    import services as S
    svc = S.load(ctx, name)
    return None if not svc else not _somebodys(p, ctx, name) and (seen := look(p)) is not None and not gone(seen, parts(S, svc))


def revive(p, ctx, tried: dict[str, list[float]]) -> list[str]:
    """`tried`: when each was started from here, kept by the caller. One that does not stay up is left to the doctor."""
    import cutoff
    import services as S
    import svcrecord
    out, now = svcrecord.settle(p, ctx), p.now()
    every = [s for s in S.all_services(ctx) if not s.get("stopped") and not s.get("purging")]
    seen = look(p) if every else None                      # one for all of them; whoever needs something is looked at again
    for svc in every:
        name, its = svc["name"], parts(S, svc)
        if not (gone(seen, its) or apart(seen, svc, its) or unfed(ctx, svc, seen, its)) or _somebodys(p, ctx, name):
            continue
        with contextlib.suppress(BlockingIOError), p.locked(ctx, "services", blocking=False), p.locked(ctx, f"service-{name}", blocking=False):
            svc = S.load(ctx, name)                       # whoever held the lock may have ended it meanwhile
            if not svc or svc.get("stopped"):
                continue
            its, seen_now = parts(S, svc), look(p)
            missing, hungry = gone(seen_now, its), unfed(ctx, svc, seen_now, its)
            for n in apart(seen_now, svc, its):
                try:
                    S.ensure_network(p, ctx, svc)
                    out.append(cutoff.join(p, ctx, n, svc["network"], "--ip", parts(S, svc)[n], service=name) or f"{n}: its network {svc['network']} is gone")
                except (S.ServiceError, p.PctlError) as e:
                    out.append(f"{n}: it is not in its network {svc['network']}: {p.redact(str(e))[:200]}")
            if not missing and not hungry:
                continue
            mine = tried[name] = [t for t in tried.get(name) or [] if clock.within(t, WINDOW, now)]
            if len(mine) >= TRIES:
                continue
            mine.append(now)
            try:
                S.start(p, ctx, name, wait=WAIT_S)
                out.append(f"service {name}: started again (" + (f"{', '.join(missing)} did not run" if missing else f"{', '.join(hungry)} had no keys") + ")")
            except Exception as e:  # noqa: BLE001 - one service must not keep the watchdog from the others and the apps
                out.append(f"service {name}: did not start: {p.redact(str(e))[:160]}")
            ctx.event("service.revived", service=name, missing=missing or hungry, ok=out[-1].startswith(f"service {name}: started again"))
    return out
