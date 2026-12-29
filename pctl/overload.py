"""The server itself has too little time: then a health check says nothing about the app that does not pass it (docs/rollback.md).

A check has a few seconds. When the provider's machine is overbooked, one program takes every processor, or the disk answers after seconds, no check
of any app ends in its time, and Docker calls all of them unhealthy, while they still answer their visitors. Up to 0.26 the watchdog started each of
them again then, one after the other, on a server that had no time to start them: apps that had answered everybody within a second were down for 20 to
50 seconds each, up to three times an hour, and a release of the last half hour was taken back for it (R14-341).

    times(save)         what the server is short of, if of anything: measured, in a tenth of a second where it is well
    Look(p, ctx)        one pass of the watchdog. The server is measured once, and only when something that runs is about to be started again
      .leaves(c)        it is not: the server is short of time and this container is not what takes it, or its check passes when it is asked once more
      .late(cs, n)      the same for what was to come up with the server, and only did not pass its check in time (hostboot.py)
      .end()            the record for the next pass and the doctor, and the one message
    findings(p, ctx)    for the doctor
"""
from __future__ import annotations

import contextlib
import json
import os
import time
from pathlib import Path

import clock
import comeup
import dockerask
import issues
import safefs

WORK, STANDS = 0.1, 0.0005  # seconds of work, what a check takes that starts an interpreter; and what stands still for so long does not work
TIMES = 10                  # who waits so many times as long as it works is short of time
WRITE = 1.0                 # seconds for one small write to reach the disk
MOST = 0.5                  # of all the processors' time: who takes that much is the one to start again
LEAVE = 1800                # seconds after which a container is started again all the same: no server goes without the watchdog for ever
OVER, AGAIN = 300, 3600     # seconds without anything left alone until it is over; and between two messages
RECORD, FRESH = "overload.json", 600        # the doctor believes a pass for so long: one takes minutes then


def _waits() -> float:
    """How many times as long as it works a program here takes. By the clock alone: the time a program has had by the kernel's word holds, with some
    kernels, what the provider took from the whole machine."""
    began = last = time.monotonic()
    worked = 0.0
    while worked < WORK and last - began < 3 * WORK * TIMES:
        before, last = last, time.monotonic()
        worked += last - before if last - before < STANDS else 0.0
    return (last - began) / max(worked, WORK / 100)


def times(save) -> dict:
    """What this server is short of, without a question to Docker. `save`: a small write that ends when the disk has it."""
    waits, at = _waits(), time.monotonic()
    save()
    write = time.monotonic() - at
    return {"of": "processor time" if waits >= TIMES else "its disk" if write >= WRITE else "", "waits": round(waits), "write": round(write, 1)}


def _ticks() -> tuple[int, int]:
    """(taken by other machines of the same provider, all of it), since the start."""
    with contextlib.suppress(OSError, ValueError, IndexError):
        n = [int(x) for x in safefs.read_text(Path("/proc/stat")).split("\n", 1)[0].split()[1:9]]
        return n[7], sum(n)
    return 0, 0


def _record(p, ctx) -> dict:
    """What the pass before has left; a damaged one counts as none."""
    rec = p.read_json(ctx.state / RECORD, {})
    if not isinstance(rec, dict) or not all(isinstance(rec.get(k) or 0, (int, float)) for k in ("since", "last", "told")):
        return {}
    left = rec.get("left") or {}
    return {**rec, "left": {k: v for k, v in left.items() if clock.epoch(v) is not None} if isinstance(left, dict) else {}}


class Look:
    def __init__(self, p, ctx) -> None:
        self.p, self.ctx, self.was = p, ctx, _record(p, ctx)
        self.found: dict | None = None
        self.left: dict[str, float] = {}                # {container: since when}
        self.apps: set[str] = set()                     # whose they are

    def _keep(self, rec: dict) -> None:
        with contextlib.suppress(OSError):              # full, or read-only: another matter, and told by others
            self.p.write_atomic(self.ctx.state / RECORD, json.dumps(rec))

    def _measure(self) -> dict:
        every = [c for label in ("managed", "platform") for c in self.p.containers([f"paas.{label}=true"])]
        used, (stolen, ticks), began = {c["Id"]: comeup.cpu_seconds(c) for c in every}, _ticks(), time.monotonic()
        found = times(lambda: self._keep(self.was))
        all_of_it, (now_stolen, now) = (time.monotonic() - began) * (os.cpu_count() or 1), _ticks()
        gone = (now_stolen - stolen) / max(now - ticks, 1)
        takes, cid, name = max((((comeup.cpu_seconds(c) - used[c["Id"]]) / all_of_it, c["Id"], _who(c)) for c in every), default=(0.0, "", ""))
        most = [cid, name, round(takes, 2)] if takes >= MOST > gone else None        # nobody here, where the provider takes most
        return {**found, "stolen": round(gone, 2), "most": most}

    def spares(self, c: dict) -> bool:
        """The server is short of time, and this container is not what takes it."""
        self.found = self._measure() if self.found is None else self.found
        now, since = self.p.now(), self.was["left"].get(c["Id"]) if self.was else None
        if not self.found["of"] or (self.found.get("most") or [""])[0] == c["Id"] or since is not None and not clock.within(since, LEAVE, now):
            return False
        self.left[c["Id"]] = now if since is None else since
        self.apps.add(_who(c))
        return True

    def passes(self, c: dict) -> bool:
        """Its own check, once more: Docker's word may be from the minute before, when the server had no time."""
        check = (c.get("Config") or {}).get("Healthcheck") or {}
        how, *words = check.get("Test") or ["NONE"]
        if how not in ("CMD", "CMD-SHELL"):
            return False
        shell = [] if how == "CMD" else (c["Config"].get("Shell") or ["/bin/sh", "-c"])
        with contextlib.suppress(dockerask.NoAnswer):
            timeout = (check.get("Timeout") or 30e9) / 1e9
            return self.p.run(["docker", "exec", c["Id"], *shell, *words], check=False, timeout=timeout).returncode == 0
        return False

    def leaves(self, c: dict) -> bool:
        return self.spares(c) or self.passes(c)

    def leaves_all(self, cs: list[dict], n: int) -> bool:
        """All `n` of them run, and those that Docker does not call healthy are left as they are."""
        return len(cs) >= n and all(c["State"]["Running"] and (_well(c) or self.leaves(c)) for c in cs)

    def late(self, cs: list[dict], n: int) -> bool:
        """All `n` of them have come up but for a health check: what else went wrong at their start is not the server's time."""
        return not all(map(_well, cs)) and self.leaves_all(cs, n)

    def end(self) -> list[str]:
        """What the next pass and the doctor go by, and one message in an hour."""
        was, now = self.was, self.p.now()
        if self.left:
            rec = {**was, "since": was.get("since") or now, **(self.found or {}), "last": now, "left": self.left, "apps": sorted(self.apps)}
            if not clock.within(rec.get("told"), AGAIN, now):
                rec |= {"told": now, "said": True}
                self.ctx.event("host.overloaded", of=rec["of"], apps=rec["apps"][:20], error=_why(rec), next="{} ({})".format(*_next(rec)))
            self._keep(rec)
            return [f"{', '.join(rec['apps'])}: not started again: this server is short of {rec['of']}"]
        if was.get("left"):
            self._keep({**was, "left": {}})             # who has been started again has as long once more
        elif was.get("since") and not clock.within(was.get("last"), OVER, now):
            if was.get("said"):
                lasted = round(was["last"] - was["since"])
                self.ctx.event("host.overload_over", seconds=lasted, detail=f"it was short of {was.get('of')} for {max(1, lasted // 60)} min")
            self._keep({"told": was.get("told")})
        return []


def _who(c: dict) -> str:
    says = (c.get("Config") or {}).get("Labels") or {}
    return f"{says['paas.app']}/{says['paas.env']}" if says.get("paas.app") and says.get("paas.env") else c["Name"].lstrip("/")


def _well(c: dict) -> bool:
    return (c["State"].get("Health") or {}).get("Status", "healthy") == "healthy"


def _why(rec: dict) -> str:
    said = f"a small write takes {rec['write']:g} s to reach the disk"
    if rec["of"] == "processor time":
        said = f"a program takes {rec['waits']} times as long as it works"
    if rec.get("most"):
        said += f"; {rec['most'][1]} takes {rec['most'][2]:.0%} of all processors"
    return said + (f"; the provider gave {rec['stolen']:.0%} of them to other machines" if rec.get("stolen", 0) >= 0.2 else "")


def _next(rec: dict) -> tuple[str, str]:
    """(a command, what to look for)"""
    if rec.get("stolen", 0) >= 0.2:
        return "top -b -n 1 | head -4", "`st` is what the provider gives to other machines: ask them for the processors you pay for, or for another host"
    if rec["of"] == "processor time":
        return "docker stats --no-stream; top -b -n 1 | head -20", "who takes the processors"
    return "docker stats --no-stream; ps -eo stat,pid,comm | grep ^D", "who writes, and who waits for the disk"


def findings(p, ctx) -> list[dict]:
    rec = _record(p, ctx)
    if not rec.get("of") or not clock.within(rec.get("last"), FRESH, p.now()):
        return []
    (cmd, why), apps = _next(rec), ", ".join(str(x) for x in (rec.get("apps") or [])[:12])
    return [issues.finding("high", f"This server is short of {rec['of']}: health checks do not end in time",
                           [_why(rec), f"since {p.iso(rec['since'])}: {apps}",
                            "they are not started again for it: that would take them down on a server that has no time to start them"],
                           [{"text": "Another machine of the provider, or one program here, takes what this server has", "confidence": "medium"}],
                           [issues.act(cmd, "safe", why)], subject="host:overload")]
