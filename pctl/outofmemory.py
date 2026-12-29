"""A container that runs into its memory limit, or that Docker starts again and again: who hears of it.

The kernel kills a process of a container that wants more than its limit. From outside that is a few requests without an
answer or a database session that broke; Docker starts the container again when it was its main process, and says nothing
when it was another one. Up to 0.26's own tests nobody was told, and a Supabase plane's gateway was killed like
that every few hours.

The kernel counts these kills for each cgroup. A container that was started again has a new cgroup and a count of zero: its
kill is in the count of the group above, which stays (cgroup v2), together with its own restart. What that count has and no
container explains happened to a unit of the server, the platform's own among them: systemd's journal names it. Read by the
watchdog once a minute; what it read is kept by its caller, in root's own state."""
from __future__ import annotations

import contextlib
import json
from pathlib import Path

import clock
import safefs

CGROUP = Path("/sys/fs/cgroup")
OWN = ("system.slice/docker-{}.scope/memory.events", "docker/{}/memory.events",                     # v2: systemd, cgroupfs
       "memory/system.slice/docker-{}.scope/memory.oom_control", "memory/docker/{}/memory.oom_control")       # v1
ABOVE = ("system.slice/memory.events", "docker/memory.events")
DAY, AGAIN, HOUR, PASSES = 86400, 6 * 3600, 3600, 3
UNIT_KILLED = "MESSAGE_ID=fe6faa94e7774663a0da52717891d8ef"          # systemd: "A process of this unit has been killed by the OOM killer"


def _kills(names, cid: str = "") -> int | None:
    for name in names:
        with contextlib.suppress(OSError, ValueError):
            for line in safefs.read_text(CGROUP / name.format(cid)).splitlines():
                if line.startswith("oom_kill "):
                    return int(line.split()[1])
    return None


def _who(c: dict) -> tuple[str, dict]:
    """How a person names it, and the event's fields for it."""
    label = (c.get("Config") or {}).get("Labels") or {}
    name = str(c.get("Name") or "").lstrip("/")
    if label.get("paas.app"):
        part = label.get("com.docker.compose.service") or name
        return f"{label['paas.app']}/{label.get('paas.env')} ({part})", {"app": label["paas.app"], "env": label.get("paas.env"), "part": part}
    if label.get("paas.service-name"):
        part = label.get("paas.service-component") or "the database"
        return f"{label['paas.service-name']} ({part})", {"service": label["paas.service-name"], "part": part}
    return name, {"service": name}


def killed(cs: list[dict], seen: dict) -> tuple[dict[str, int], list[str], int]:
    """({container id: kills since the last pass}, [those Docker started again since], kills no container explains); `seen`
    becomes what this pass read. The first pass of all only looks: what was before it is nobody's news."""
    first, own, restarts = "own" not in seen, seen.get("own") or {}, seen.get("restarts") or {}
    above, new_own, new_restarts, hits, again = _kills(ABOVE), {}, {}, {}, []
    for c in cs:
        cid, n = c["Id"], int(c.get("RestartCount") or 0)
        count = _kills(OWN, cid) or 0
        new_own[cid], new_restarts[cid] = count, n
        if started := n > int(restarts.get(cid, n)):
            again.append(cid)
        if rise := count - (0 if started else int(own.get(cid) or 0)):
            hits[cid] = max(0, rise)
    before = seen.get("above")
    if again and above is not None and before is not None and above - before > sum(hits.values()):
        hits.update({cid: 1 for cid in again if not hits.get(cid)})
    rest = 0 if above is None or before is None else max(0, above - before - sum(hits.values()))
    seen.update(own=new_own, restarts=new_restarts, above=above)
    return ({}, [], 0) if first else ({cid: n for cid, n in hits.items() if n}, again, rest)


def _units(p, since: float) -> dict[str, int]:
    """{unit: kills} of systemd's own words. Not a container's scope: one that is still there was counted, and one that is
    gone was a release that did not start, which its deploy said. Nor the slice a unit is in: systemd says the same of both, and
    the owner got a second message about a `system.slice` for one kill."""
    r = p.run(["journalctl", "-q", "-o", "json", "--output-fields=UNIT", f"--since=@{int(since)}", UNIT_KILLED], check=False, timeout=30)
    out: dict[str, int] = {}
    for line in (r.stdout or "").splitlines():
        with contextlib.suppress(ValueError, AttributeError):
            unit = str(json.loads(line).get("UNIT") or "")
            if unit and not unit.startswith("docker-") and not unit.endswith(".slice"):
                out[unit] = out.get(unit, 0) + 1
    return out


def watch(p, ctx, seen: dict) -> list[str]:
    cs = [*p.containers(["paas.managed=true"]), *p.containers(["paas.platform=true"])]
    hits, again, rest = killed(cs, seen)
    now, out, past = p.now(), [], seen.setdefault("past", {})
    before, seen["at"] = seen.get("at", now - 60), now
    for unit, n in (_units(p, before) if rest else {}).items():
        rec = past.setdefault(unit, {"kills": [], "again": [], "limit": 0, "unit": unit})
        rec["kills"].append([now, n])
        if not clock.within(rec.get("told"), AGAIN, now):
            rec["told"] = now
            ctx.event("container.out_of_memory", service=unit, error="its memory limit or the server's memory was reached and the kernel "
                      "stopped a process of it", next=remedy(rec))
        out.append(f"{unit}: the kernel stopped a process of it for its memory")
    for c in cs:
        cid = c["Id"]
        if cid not in hits and cid not in again:
            continue
        who, fields = _who(c)
        rec = past.setdefault(who, {"kills": [], "again": [], **fields})
        rec["limit"] = int((c.get("HostConfig") or {}).get("Memory") or 0)
        if cid in hits:
            rec["kills"].append([now, hits[cid]])
            if not clock.within(rec.get("told"), AGAIN, now):
                rec["told"] = now
                ctx.event("container.out_of_memory", **fields, limit=p.fmt_bytes(rec["limit"]),
                          error=f"{fields.get('part') or who} reached its limit of {p.fmt_bytes(rec['limit'])} and the kernel stopped a process in it",
                          next=remedy(fields))
            out.append(f"{who}: reached its memory limit of {p.fmt_bytes(rec['limit'])}")
        elif "app" not in fields:                         # an app that keeps failing has the watchdog's own rules
            rec["again"] = [t for t in rec["again"] if clock.within(t, HOUR, now)] + [now]
            if len(rec["again"]) >= PASSES and not clock.within(rec.get("told_again"), AGAIN, now):
                rec["told_again"] = now
                ctx.event("container.keeps_restarting", **fields, error=f"started again in {len(rec['again'])} of the last 60 minutes",
                          next=f"journalctl CONTAINER_NAME={str(c.get('Name') or '').lstrip('/')} -n 50")
    for who, rec in list(past.items()):
        rec["kills"] = [x for x in rec["kills"] if clock.within(x[0], DAY, now)]
        if not rec["kills"] and not [t for t in rec["again"] if clock.within(t, DAY, now)]:
            del past[who]
    return out


def remedy(rec: dict) -> str:
    if rec.get("unit"):
        return f"journalctl -u {rec['unit']} -n 50, and pctl capacity: is there memory left on this server?"
    if rec.get("app"):
        return f"more memory for it in apps/{rec['app']}/paas.toml, or less work at once in the app"
    if rec.get("part"):
        return f"pctl service resize {rec['service']} --memory SIZE"
    return f"journalctl CONTAINER_NAME={rec['service']} -n 50"


def findings(p, ctx) -> list[dict]:
    """For the doctor: what ran out of its memory in the last day, the worst first."""
    seen = (p.read_json(ctx.state / "watchdog.json", {}) or {}).get("_mem") or {}
    now, out = p.now(), []
    for who, rec in (seen.get("past") or {}).items():
        times = [x for x in rec.get("kills") or [] if clock.within(x[0], DAY, now)]
        if n := sum(x[1] for x in times):
            out.append({"who": who, "n": n, "limit": p.fmt_bytes(rec["limit"]) if rec.get("limit") else "", "last": max(x[0] for x in times), "next": remedy(rec),
                        "severity": "high" if n >= PASSES or rec.get("part") == "the database" or rec.get("unit") else "medium"})
    return sorted(out, key=lambda x: -x["n"])
