"""The containers of an app are started, and waited for until each answers its health check: at most the app's `wait_timeout`.

`docker compose up --wait` gives up at the first moment a container counts as unhealthy, and for Docker that is also one whose program has just ended
and which is started again a moment later. So an app that ends as long as its database does not answer, as much does that was written for
`restart: always`, failed its deploy within a second or two, where a plain `docker compose up -d` has it running shortly afterwards (up to 0.26, R14-271).
Its database was stopped with it, often in the middle of setting itself up, and MySQL and PostgreSQL do not take that up again: the user and the
database that the app asks for were missing at every later try as well.

So nothing is judged here while another part of the app that it may need is still on its way: neither a program that ends, nor one that does one thing
(a `migrate`) and failed at it, nor a health check that says no. Once all else is there, the first has a few more tries, the second is run again, and the
third is asked again.

And no health check ends it for an app that is at work. Metabase, SonarQube and many others make their tables at the first start, for minutes on a small
server, and answer only then. Stopped half way they find their own lock in the database at every later start (up to 0.26, R14-290)."""
from __future__ import annotations

import contextlib
import math
import re
import subprocess
import time
from pathlib import Path

import clock
import making
import reach
import safefs

TRIES = 6                   # times one may end while nothing else is missing. Docker waits longer before each start: about 3 seconds until here
SLOW, ENOUGH = 2, 15        # or so many times within at least so many seconds: one that takes long to end does not get six tries
AGAIN = 2                   # times that one which does one thing, and failed at it before all else was there, is run again
NOTICES = 10                # seconds that one has to notice that what it needs is there, before its health check counts
STEADY = 3                  # seconds that one without a health check has to stay up after it had ended
SILENT = 120                # seconds after which one that has no health check and listens nowhere counts as there: some never listen
WORKS, LATELY, GLANCE = .15, 10, 2      # of a processor, or of the part of one that they may have, that its programs use together over so many seconds while it is at work
IDLE = .05                  # less than this since its start: it was not, and nobody has to wait for those seconds to know
CGROUPS, OF = Path("/sys/fs/cgroup"), ("system.slice/docker-{}.scope", "docker/{}", "unified/docker/{}")     # where the kernel counts what a container uses
EVERY = 1                   # second between two looks
_NOT_THERE = re.compile(r": (?:(?:command )?not found|Permission denied|No such file or directory|cannot execute[^:]*)\Z")          # a shell's word on a program


def up(p, project: str, xdir, wait: float, *how: str, parts: list[str] | None = None, say=None) -> subprocess.CompletedProcess:
    """`docker compose up` of these files, and how it ended: 0 when all of them came up, else `stderr` says which did not and why. `how`: more
    words for Compose. `parts`: the services it is about, when not all. `say(text)`: for who is waiting."""
    began = time.monotonic()
    end, look, told = began + wait, _Look(p, project, parts), False
    while True:
        left = max(1, math.ceil(end - time.monotonic()))
        r = p.run(p.compose_cmd(project, xdir, "up", "-d", "--wait", "--wait-timeout", str(left), "--pull", "never", *how), check=False, timeout=left + 120)
        if r.returncode and making.TAKEN.search(r.stderr or "") and time.monotonic() < min(end, began + making.STILL):
            time.sleep(EVERY)                                       # Docker is still at work on one that a killed run asked for; then Compose finds it
            continue
        over = time.monotonic() >= end and "application not healthy after" in (r.stderr or "")         # Compose's word for the end of the time: it names nobody
        if r.returncode == 0 or not over and (time.monotonic() >= end or not look.may_come()):
            return r
        if say and not told and not over:
            say(f"{look.words()}: waiting until everything is there")
            told = True
        why = look.until(end)
        if why is not None:
            if told and not why:
                say(f"{look.words()} before everything was there, and came up then")
            return subprocess.CompletedProcess(r.args, 1 if why else 0, r.stdout, why)
        how = tuple(x for x in how if x != "--force-recreate")          # once more, for what Compose has not started: it waited for the one that ended


def missing(p, project: str, service: str):
    """For who asks the app itself, and gets an error: a function that names the parts which `service` may still be waiting for."""
    look = _Look(p, project, None)

    def coming() -> list[str]:
        cs = look.mine()
        return sorted({_service(o) for c in cs if _service(c) == service for o in look.coming(c, cs)})
    return coming


def let_finish(p, project: str, but: str, say=None) -> None:
    """Before a release that failed is taken away. What has a volume and is not ready yet may be a database that sets itself up for the first time:
    stopped half way it never comes up again, under the next release neither. `but`: the service that serves the web."""
    with contextlib.suppress(p.PctlError):                      # Docker does not answer: then nobody can tell
        look, end = _Look(p, project, None), time.monotonic() + SILENT
        while (busy := sorted({_service(c) for c in look.mine() if _service(c) != but and look.sets_up(c)})) and time.monotonic() < end:
            if say:
                say(f"{' and '.join(busy)} may be setting {'itself' if len(busy) == 1 else 'themselves'} up for the first time: not stopped half way")
                say = None
            time.sleep(EVERY)


class _Look:
    """What Docker says of the containers of one project, look by look."""

    def __init__(self, p, project: str, parts: list[str] | None) -> None:
        self.p, self.project, self.parts = p, project, parts
        self.seen: dict[str, tuple[int, int, str]] = {}     # {id: (Docker's count of restarts, how often it ended since this began, its service)}
        self.since: dict[str, tuple[str, float]] = {}       # {id: (its last start, when that was)}
        self.before: dict[str, tuple[int, float]] = {}      # {id: (how often it had ended, when) something else was still on its way}
        self.other: dict[str, float] = {}                   # {id: the same by the server's clock}, not counting what only has to be asked again
        self.here: set[str] = set()                         # those that have come up, if only for a moment
        self.arrived = 0.0                                  # when the last of them did, by the server's clock
        self.called: set[str] = set()                       # started at once, not when Docker's turn came
        self.again: dict[str, int] = {}                     # {id of one that does one thing: how often it was run again}
        self.code: dict[str, int] = {}                      # {id: how it ended}: Docker forgets that when it starts it again
        self.off: dict[str, str] = {}                       # {service: what else kept it from coming up}
        self.work: list[tuple[float, float]] = []           # (when, processor seconds that its programs had used), over the last seconds
        self.began = time.monotonic()
        for c in self.mine():                               # one that was there before: what happened to it last week does not count
            self.seen[c["Id"]] = _restarts(c), 0, _service(c)

    def mine(self) -> list[dict]:
        out = []
        for c in self.p.containers([f"com.docker.compose.project={self.project}"], jobs=True):
            label = _labels(c)
            if "paas.job" not in label and label.get("com.docker.compose.oneoff") != "True" and (self.parts is None or _service(c) in self.parts):
                out.append(c)
        return out

    def ends(self, c: dict) -> int:
        """How often its program ended since this began, and Docker started it again or is about to."""
        now, (was, n, _) = _restarts(c), self.seen.get(c["Id"], (0, 0, ""))
        n += now - was if now >= was else now               # a start by hand begins Docker's count anew
        self.seen[c["Id"]] = now, n, _service(c)
        if c["State"].get("Restarting"):
            self.code[c["Id"]] = c["State"].get("ExitCode")
        return n

    def exited(self, c: dict, n: int) -> str:
        code = self.code.get(c["Id"])
        return f"container {c['Name'].lstrip('/')} exited{'' if code is None else f' ({code})'} {_times(n)}"

    def words(self) -> str:
        """What kept Compose from calling it done."""
        n: dict[str, int] = {}
        for _, ended, service in self.seen.values():
            n[service] = n.get(service, 0) + ended
        return " and ".join(sorted([f"{s} ended {_times(k)}" for s, k in n.items() if k] + [f"{s} {what}" for s, what in self.off.items() if not n.get(s)])
                            ) or "one of its programs ended"

    def may_come(self) -> bool:
        """Compose gave up. True: what it gave up for may still come. All else is as Compose says."""
        cs = self.mine()
        ended = any([self.ends(c) or c["State"].get("Restarting") for c in cs])
        self.seen = {c["Id"]: self.seen[c["Id"]] for c in cs}
        lost = [c for c in self.absent(cs) if _lost(c)]
        return not any([self.out(c, cs) for c in lost]) and bool(ended or lost)

    def up_for(self, c: dict) -> float:
        """Seconds since its last start: by this process's own clock, once it has seen that start."""
        start = str(c["State"].get("StartedAt"))
        if (self.since.get(c["Id"]) or ("",))[0] != start:
            self.since[c["Id"]] = start, time.monotonic() - max(0.0, time.time() - (clock.epoch(start) or time.time()))
        return time.monotonic() - self.since[c["Id"]][1]

    def there(self, c: dict) -> bool:
        """Has it come up, as far as Docker can say?"""
        up_for = self.up_for(c)
        if _once(c):
            return _done(c)
        if not _runs(c):
            return False
        health = _health(c)
        return health == "healthy" if health else up_for >= STEADY or not self.ends(c)

    def on_its_way(self, o: dict, c: dict) -> bool:
        """May `c` fail because `o` is not ready yet? Not when that one fails as well, nor when it is of the same image: both have the same fault then,
        unless `c` names it in `depends_on`, as a `migrate` does that is run with the client in the database's own image.
        One that has no health check can run without being ready: then it has to listen, for others than itself, if its image says that it does or `c`
        names it. (A database that sets itself up for the first time does not listen.)"""
        named = _service(o) in dict(_needs(c))
        if o is c or o.get("Image") == c.get("Image") and not named or _created(o) or self.ends(o) and (not _runs(o) or self.up_for(o) < STEADY):
            return False
        if _sick(o):
            return not self.asked_since(o)
        if not self.there(o):
            return True
        return not _health(o) and not _once(o) and (_ports(o) or named) and self.silent(o)

    def silent(self, c: dict) -> bool:
        """It listens for nobody else yet. After two minutes it is one that never does."""
        return self.up_for(c) < SILENT and all(x.startswith(("127.", "[::1]")) for x in reach.listens(c))

    def sets_up(self, c: dict) -> bool:
        """It writes to a volume, and has not been ready since its first start."""
        if _once(c) or _restarts(c) or not c["State"].get("Running") or not any(m.get("Type") == "volume" and m.get("RW") for m in c.get("Mounts") or []):
            return False
        return _health(c) != "healthy" and self.up_for(c) < SILENT if _health(c) else _ports(c) and self.silent(c)

    def coming(self, c: dict, cs: list[dict]) -> list[dict]:
        """What this one may be waiting for."""
        if out := [o for o in cs if self.on_its_way(o, c)]:
            self.before[c["Id"]] = self.ends(c), time.monotonic()
            if not all(map(_sick, out)):                    # two that are sick do not wait for each other
                self.other[c["Id"]] = time.time()
        return out

    def asked_since(self, c: dict) -> bool:
        """Has its health check said no since all else was there, and it had a moment to notice that?"""
        at = clock.epoch((((c["State"].get("Health") or {}).get("Log") or [{}])[-1] or {}).get("Start"))
        return c["Id"] not in self.before or at is not None and at > max(self.other.get(c["Id"], 0.0), self.arrived) + NOTICES

    def at_work(self, cs: list[dict], over: float = LATELY) -> bool | None:
        """Its programs use a good part of a processor, all together: the app's or its database's. None: nobody can tell yet, `over` has not passed."""
        now, used, run = time.monotonic(), sum(map(cpu_seconds, cs)), [c for c in cs if _runs(c)]
        may = min(1.0, sum(((c.get("HostConfig") or {}).get("NanoCpus") or 1e9) / 1e9 for c in run))
        if not run or used < IDLE * may * max(map(self.up_for, run)):
            return False
        if not self.work or self.work[-1][0] != now:
            self.work.append((now, used))
        if now - self.work[0][0] < over:
            return None
        while now - self.work[1][0] >= LATELY:
            del self.work[0]
        return used - self.work[0][1] >= WORKS * may * (now - self.work[0][0])

    def absent(self, cs: list[dict]) -> list[dict]:
        """Those that have not come up. Who may be waiting for whom is known before any of them is judged."""
        out = [c for c in cs if not self.there(c)]
        if new := {c["Id"] for c in cs} - {c["Id"] for c in out} - self.here:
            self.here |= new
            self.arrived = time.time()
        for c in out:
            self.coming(c, cs)
        return out

    def out(self, c: dict, cs: list[dict]) -> str:
        """Why this one will not come any more, or ""."""
        why = _lost(c)
        if not why or c["State"].get("Error") or not (_once(c) or c["State"].get("Running")):
            return why
        self.off[_service(c)] = "failed" if _once(c) else "did not answer its health check"
        if self.coming(c, cs):
            return ""
        if _sick(c) and (works := self.at_work(cs)) is not False:
            if works:                                       # once it is done its health check has to be asked again
                self.before[c["Id"]], self.other[c["Id"]] = (self.ends(c), time.monotonic()), time.time()
            return ""
        return why if (c["Id"] not in self.before or self.again.get(c["Id"], 0) >= AGAIN if _once(c) else self.asked_since(c)) else ""

    def until(self, end: float) -> str | None:
        """"" when all of them came up, else why not. None: Compose has more to start."""
        while True:
            cs, now = self.mine(), time.monotonic()
            absent = self.absent(cs)
            if lost := [w for c in absent if (w := self.out(c, cs))]:
                return "; ".join(lost)
            for c in absent:
                if why := self.tried(c, cs, now):
                    return why
            if cs and not absent and {c["Id"] for c in cs} == self.seen.keys():
                return ""
            if now >= end:
                return "; ".join(self.late(c) for c in absent if not _created(c)) or "not all of its containers were started"
            time.sleep(EVERY)
            again = [c for c in absent if _once(c) and _lost(c) and not self.coming(c, cs)]
            if again or any(_created(c) and _may_start(c, cs) for c in absent):
                for c in again:
                    self.again[c["Id"]] = self.again.get(c["Id"], 0) + 1
                return None                                     # it waited for one that ended, and that one is there now

    def late(self, c: dict) -> str:
        if _once(c):
            return _lost(c) or f"service \"{_service(c)}\" was not done in time"
        n, name = self.ends(c), c["Name"].lstrip("/")
        if not n and self.at_work(self.mine(), GLANCE) is None:
            time.sleep(GLANCE)                                          # Compose waited all the time, and nobody has looked yet
        if not n and self.at_work(self.mine(), GLANCE):
            return f"container {name} was still at work when the time was over, and its health check did not succeed yet"
        return f"{self.exited(c, n)} and did not stay up" if n else f"container {name}: its health check did not succeed in time"

    def tried(self, c: dict, cs: list[dict], now: float) -> str:
        """Why another start will not help this one, or ""."""
        n, name = self.ends(c), c["Name"].lstrip("/")
        if self.coming(c, cs):
            return ""
        before, since = self.before.get(c["Id"], (0, self.began))
        if n - before >= TRIES or n - before >= SLOW and now - since >= ENOUGH:
            return f"{self.exited(c, n)}, and nothing else of the app was missing{' in the end' if before else ''}"
        if c["State"].get("Restarting") and _restarts(c) >= TRIES and c["Id"] not in self.called:       # Docker's next start of it may be a minute away
            self.called.add(c["Id"])
            self.p.run(["docker", "restart", name], check=False, timeout=120)
        return ""


def _labels(c: dict) -> dict:
    return (c.get("Config") or {}).get("Labels") or {}


def _service(c: dict) -> str:
    return _labels(c).get("com.docker.compose.service") or c["Name"].lstrip("/")


def _once(c: dict) -> bool:
    """It does one thing and ends (composefile.once)."""
    return "paas.once" in _labels(c)


def cpu_seconds(c: dict) -> float:
    """Seconds of a processor that its programs have used since its last start."""
    for at in OF:
        with contextlib.suppress(OSError, ValueError, IndexError):
            return int(safefs.read_text(CGROUPS / at.format(c["Id"]) / "cpu.stat").split("usage_usec", 1)[1].split()[0]) / 1e6
    return 0.0


def _health(c: dict) -> str | None:
    return (c["State"].get("Health") or {}).get("Status")


def last_words(p, project: str, why: str) -> str:
    """What the containers that `why` says have ended said before that, where they run again: a new start may print more than the end of the log holds, and what
    counts is why the one before it ended. Metabase ran out of memory after three minutes, and its record had 200 lines of its second start."""
    said: list[str] = []
    with contextlib.suppress(p.PctlError, KeyError):
        for c in p.containers([f"com.docker.compose.project={project}"]):
            name = c["Name"].lstrip("/")
            if f"container {name} exited" in why and _runs(c) and _restarts(c):
                r = p.run(["docker", "logs", "--until", c["State"]["StartedAt"], "--tail", "60", name], check=False)
                said += [f"{name.removeprefix(project + '-')}  | {ln}" for ln in (r.stdout + r.stderr).splitlines()]
    return "\n".join(said)


def last_answer(c: dict) -> tuple[int, str] | None:
    """What its health check said when it was asked last, if not that all is well: (exit code, line). One that tries a program after another, as an import's
    does (`curl … || wget … || bash …`), ends with "bash: not found" where wget is there and got no answer: then wget's word is what counts."""
    health = c["State"].get("Health") or {}
    if not (log := health.get("Log")) or health.get("Status") == "healthy":
        return None
    code, lines = log[-1].get("ExitCode"), [ln.strip() for ln in str(log[-1].get("Output") or "").splitlines() if ln.strip()]
    asked = [ln for ln in lines if not _NOT_THERE.search(ln)]
    tried = " ".join(map(str, (c["Config"].get("Healthcheck") or {}).get("Test") or [])).count("||") + 1
    if code in (126, 127) and (asked or len(lines) < tried):
        return 1, asked[-1] if asked else "no answer"
    return code, lines[-1] if lines else ""


def _runs(c: dict) -> bool:
    """Its program runs. Docker calls it running, too, while it waits to start it again."""
    return bool(c["State"].get("Running") and not c["State"].get("Restarting"))


def _sick(c: dict) -> bool:
    """It runs, and its health check says no. (One whose program has just ended is called unhealthy too.)"""
    return _runs(c) and _health(c) == "unhealthy"


def _needs(c: dict) -> list[tuple[str, str]]:
    """What it names in `depends_on`, and until when Compose waits: it writes that down as `db:service_healthy:false,…`."""
    words = (_labels(c).get("com.docker.compose.depends_on") or "").split(",")
    return [(service, how) for service, _, how in (w.rsplit(":", 1)[0].partition(":") for w in words if w)]


def _ports(c: dict) -> bool:
    """Its image, or `expose`, says that it listens somewhere."""
    return bool((c.get("Config") or {}).get("ExposedPorts"))


def _restarts(c: dict) -> int:
    return int(c.get("RestartCount") or 0)


def _created(c: dict) -> bool:
    """Compose made it and has not started it."""
    return c["State"].get("Status") == "created"


def _may_start(c: dict, cs: list[dict]) -> bool:
    """Is all there now that Compose waits for before it starts this one?"""
    by = {_service(x): x for x in cs}
    return all(_done(o) if how == "service_completed_successfully" else _health(o) == "healthy" if how == "service_healthy" else o["State"].get("Running") or _done(o)
               for o, how in ((by[service], how) for service, how in _needs(c) if service in by))


def _done(c: dict) -> bool:
    return _once(c) and c["State"].get("Status") == "exited" and c["State"].get("ExitCode") == 0


def _times(n: int) -> str:
    return "once" if n == 1 else f"{n} times"


def _lost(c: dict) -> str:
    """Why this one will not come any more: its own health check says so while it runs, or it ended and Docker leaves it."""
    st = c["State"]
    if st.get("Restarting") or _created(c) or _done(c):
        return ""
    if st.get("Running"):
        return f"container {c['Name'].lstrip('/')} is unhealthy" if _sick(c) else ""
    if _once(c):
        return f"service \"{_service(c)}\" didn't complete successfully: exit {st.get('ExitCode')}"
    return f"container {c['Name'].lstrip('/')} exited ({st.get('ExitCode')})" + (f": {st['Error']}" if st.get("Error") else "")
