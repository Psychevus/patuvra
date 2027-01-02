"""Scheduled jobs: commands an app runs on a timetable, declared in its paas.toml and shipped with its releases
(docs/jobs.md).

    [jobs.cleanup]
    schedule = "*/15 * * * *"            # five-field cron, or @hourly @daily @weekly @monthly @yearly
    command = ["node", "scripts/cleanup.js"]
    timezone = "Europe/Berlin"           # optional, default UTC
    service = "web"                      # optional, default route_service
    envs = ["production"]                # optional, default every environment (never previews)
    timeout = "10m"                      # optional, 10s .. 24h, default 10m
    catch_up = true                      # optional: run once for the newest slot missed while the host was down

What makes them different from a crontab next to the app:

* **Part of the release.** The jobs of an environment are in its release spec, so they are signed, reviewed and
  content-addressed like everything else: a rollback brings back the jobs the older code expects, and a job always
  runs the exact image digest, configuration, secrets, network and limits of the release that is live when it
  starts. A changed schedule is a new release (blue/green, no downtime).
* **No shell, anywhere.** `command` is a list of arguments handed to the container as its argv. A string is
  refused. Nothing on the host interprets it (a crontab or `sh -c` line built from an app's file is how a command
  injection reaches the host).
* **One at a time, each slot once.** A job that is still running when its next slot comes is not started twice;
  the skip is recorded. A run longer than its timeout is stopped. Every run is recorded as "started" (its run id,
  slot and container) before it starts, and a slot that started or ran is never started again (0.24). What decides
  that is a state of its own (jobstate.py, 0.28), not the end of a history that is cut back. While Docker does not say
  whether a run still goes, none is started beside it.
* **Outcomes, never guesses.** A run whose pctl died is settled by the next tick from its container's exit code;
  with no container left it is "uncertain" (`job.uncertain`), never retried. Only a run that never started (no
  container was made: "not_started") is tried again, five tries in all within an hour.
* **Evidence.** Every slot is accounted for: run (with exit code, seconds, release, the end of its output), skipped,
  or missed because the host was down. Failures and missed runs raise alerts (`job.failed`, `job.missed`).
* **Previews never run jobs**, as they never receive production secrets.

The paas-jobs.timer runs `pctl jobs tick` every minute. A tick is idempotent per minute and starts each due run as
its own transient systemd unit (`paas-job-<app>-<env>-<job>-<stamp>`), so a slow job never delays the next tick.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
import clock as clockmod  # `clock` is a name of its own in here
import issues  # noqa: E402
import jobstate  # noqa: E402
import logshare
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees
from rootledger import make_ledger, mirror_dir, writes_mirror  # noqa: F401 - others ask for them here

JOB_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,30}\Z")
JOB_KEYS = {"schedule", "command", "timezone", "service", "envs", "timeout", "catch_up"}
RELEASE_KEYS = {"command", "service", "envs", "timeout", "previews"}
RELEASE_TIMEOUT_MAX = 3600
MAX_JOBS, MAX_ARGS, MAX_ARG = 20, 64, 4096
TIMEOUT_DEFAULT, TIMEOUT_MIN, TIMEOUT_MAX = 600, 10, 86400
OUTPUT_TAIL = 4000
MAX_GAP = 24 * 60                # minutes looked back minute by minute for missed slots after the host was down
LONG_GAP = 400 * 24 * 60         # and at most (a yearly job), from one slot to the next
LONG_SLOTS = 2000                # slots of a job counted before that day; a job that runs every minute has more
CLOCK_AHEAD = 5                  # minutes the last tick may lie ahead of now before the clock is said to have been wrong
UNIT = "paas-job-{app}-{env}-{job}-{stamp}"


class JobError(Exception):
    pass


# ------------------------------------------------------------------------------------------------ cron
MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun",
                                      "jul", "aug", "sep", "oct", "nov", "dec"), 1)}
DAYS = {d: i for i, d in enumerate(("sun", "mon", "tue", "wed", "thu", "fri", "sat"))}
MACROS = {"@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *", "@monthly": "0 0 1 * *", "@weekly": "0 0 * * 0",
          "@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@hourly": "0 * * * *"}
FIELDS = (("minute", 0, 59, {}), ("hour", 0, 23, {}), ("day of month", 1, 31, {}), ("month", 1, 12, MONTHS),
          ("day of week", 0, 7, DAYS))


class Cron:
    """A five-field cron expression with the semantics of Vixie cron, which most people know: lists, ranges, steps,
    month and day names, 0 or 7 for Sunday, and when both the day of month and the day of week are restricted, a day
    matches when either does."""

    def __init__(self, expr: str):
        text = " ".join(str(expr or "").split())
        if not text or len(text) > 200:
            raise JobError("a schedule is needed, like \"*/15 * * * *\" or \"@daily\"")
        if text.startswith("@"):
            if text.lower() not in MACROS:
                raise JobError(f"unknown schedule {text!r} (@hourly, @daily, @weekly, @monthly or @yearly; "
                               "@reboot is not offered: a job runs on a timetable)")
            text = MACROS[text.lower()]
        parts = text.split(" ")
        if len(parts) != 5:
            raise JobError(f"schedule {expr!r}: five fields are needed (minute hour day-of-month month day-of-week)")
        self.expr = " ".join(parts)
        sets = [self._field(p, *f) for p, f in zip(parts, FIELDS)]
        if 7 in sets[4]:
            sets[4] = (sets[4] - {7}) | {0}
        self.minute, self.hour, self.dom, self.month, self.dow = sets
        self.dom_star, self.dow_star = parts[2] in ("*", "?"), parts[4] in ("*", "?")
        if not any(self._day_ok(y, m, d) for y in (2024, 2025, 2026, 2027) for m in self.month for d in self.dom):
            raise JobError(f"schedule {expr!r} never runs (no such day)")

    @staticmethod
    def _value(tok: str, name: str, lo: int, hi: int, names: dict) -> int:
        t = tok.lower()
        if t in names:
            return names[t]
        if not t.isdigit() or len(t) > 2:
            raise JobError(f"{name}: {tok!r} is not a number" + (" or a name" if names else ""))
        v = int(t)
        if not lo <= v <= hi:
            raise JobError(f"{name}: {v} is outside {lo}-{hi}")
        return v

    def _field(self, text: str, name: str, lo: int, hi: int, names: dict) -> frozenset:
        out: set[int] = set()
        for item in text.split(","):
            if not item:
                raise JobError(f"{name}: empty list item")
            rng, _, step = item.partition("/")
            if step:
                if not step.isdigit() or not 1 <= int(step) <= hi - lo + 1:
                    raise JobError(f"{name}: bad step {step!r}")
            st = int(step) if step else 1
            if rng in ("*", "?"):
                a, b = lo, (6 if name == "day of week" else hi)
            elif "-" in rng:
                x, _, y = rng.partition("-")
                a, b = self._value(x, name, lo, hi, names), self._value(y, name, lo, hi, names)
                if a > b:
                    raise JobError(f"{name}: range {rng!r} goes backwards")
            else:
                a = self._value(rng, name, lo, hi, names)
                b = (6 if name == "day of week" else hi) if step else a
            out.update(range(a, b + 1, st))
        return frozenset(out)

    def _day_ok(self, y: int, m: int, d: int) -> bool:
        try:
            date = dt.date(y, m, d)
        except ValueError:
            return False
        dom_hit, dow_hit = d in self.dom, (date.isoweekday() % 7) in self.dow
        if self.dom_star or self.dow_star:
            return dom_hit and dow_hit
        return dom_hit or dow_hit

    def matches(self, t: dt.datetime) -> bool:
        """Does this wall-clock minute (in the job's timezone) match?"""
        return (t.minute in self.minute and t.hour in self.hour and t.month in self.month
                and self._day_ok(t.year, t.month, t.day))


def _tz(name: str | None):
    if not name or name == "UTC":
        return dt.timezone.utc
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, TypeError) as e:
        raise JobError(f"unknown time zone {name!r} (an IANA name like Europe/Berlin)") from e


def _local(minute: int, tz) -> dt.datetime:
    return dt.datetime.fromtimestamp(minute * 60, dt.timezone.utc).astimezone(tz)


def slot_matches(cron: Cron, minute: int, tz) -> bool:
    """minute = whole minutes since the epoch (UTC)."""
    return cron.matches(_local(minute, tz))


def next_slot(cron: Cron, after_minute: int, tz, horizon_days: int = 1462) -> int | None:
    """The first matching minute after after_minute, skipping whole days and hours that cannot match."""
    m, end = after_minute + 1, after_minute + horizon_days * 1440
    while m <= end:
        t = _local(m, tz)
        if t.month not in cron.month or not cron._day_ok(t.year, t.month, t.day):
            m += (24 * 60 - (t.hour * 60 + t.minute))      # next local midnight (DST: at worst an hour early)
            continue
        if t.hour not in cron.hour:
            m += 60 - t.minute
            continue
        if t.minute in cron.minute:
            return m
        m += 1
    return None


def parse_duration(v, default: int = TIMEOUT_DEFAULT) -> int:
    if v is None:
        return default
    if isinstance(v, bool):
        raise JobError("timeout: a duration like \"90s\", \"10m\" or \"2h\"")
    if isinstance(v, int):
        secs = v
    else:
        m = re.fullmatch(r"\s*(\d{1,6})\s*([smh]?)\s*", str(v))
        if not m:
            raise JobError(f"timeout: {v!r} is not a duration like \"90s\", \"10m\" or \"2h\"")
        secs = int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600}[m.group(2)]
    if not TIMEOUT_MIN <= secs <= TIMEOUT_MAX:
        raise JobError(f"timeout: {secs} s is outside {TIMEOUT_MIN} s - 24 h")
    return secs


# ------------------------------------------------------------------------------------------ the manifest
def check(paas: dict, compose: dict | None, env: str) -> tuple[dict, list[str]]:
    """The jobs of one environment, normalised for the release spec, and what is wrong with the declaration.
    A preview never has jobs. Problems are policy violations: the release is refused, nothing half-applies."""
    raw = paas.get("jobs")
    if raw is None:
        return {}, []
    if not isinstance(raw, dict):
        return {}, ["jobs: a table of [jobs.NAME] sections"]
    if len(raw) > MAX_JOBS:
        return {}, [f"jobs: at most {MAX_JOBS} per app"]
    services = set((compose or {}).get("services") or {})
    declared_envs = {e for e in (paas.get("env") or {}) if e != "preview"}
    out, bad = {}, []
    for name, j in sorted(raw.items()):
        where = f"jobs.{name}"
        if not JOB_NAME_RE.match(str(name)):
            bad.append(f"{where}: a job name is lowercase letters, digits and '-' (at most 31)")
            continue
        if not isinstance(j, dict):
            bad.append(f"{where}: a table is expected")
            continue
        extra = sorted(set(j) - JOB_KEYS)
        if extra:
            bad.append(f"{where}: keys not allowed: {extra}")
            continue
        try:
            cmd = j.get("command")
            if isinstance(cmd, str):
                raise JobError("command is a list of arguments, like [\"node\", \"jobs/cleanup.js\"]: a single string "
                               "would need a shell, and no shell is used")
            if not isinstance(cmd, list) or not 1 <= len(cmd) <= MAX_ARGS or \
                    not all(isinstance(a, str) and 0 < len(a) <= MAX_ARG and "\x00" not in a for a in cmd):
                raise JobError(f"command: a list of 1 to {MAX_ARGS} non-empty strings")
            cron = Cron(j.get("schedule"))
            tzname = j.get("timezone") or "UTC"
            if not isinstance(tzname, str):
                raise JobError("timezone: an IANA name like Europe/Berlin")
            _tz(tzname)
            svc = j.get("service") or paas.get("route_service")
            if not isinstance(svc, str) or (services and svc not in services):
                raise JobError(f"service {svc!r} is not in compose.yaml")
            envs = j.get("envs")
            if envs is not None and (not isinstance(envs, list) or not all(isinstance(e, str) for e in envs) or not envs):
                raise JobError("envs: a list of environment names")
            for e in envs or []:
                if e not in declared_envs:
                    raise JobError(f"envs: no environment {e!r} in paas.toml" + (" (previews never run jobs)" if e == "preview" else ""))
            timeout = parse_duration(j.get("timeout"))
            if "catch_up" in j and not isinstance(j["catch_up"], bool):
                raise JobError("catch_up: true or false")
        except JobError as e:
            bad.append(f"{where}: {e}")
            continue
        if envs is not None and env not in envs:
            continue
        out[name] = {"schedule": cron.expr, "timezone": tzname, "command": list(cmd), "service": svc,
                     "timeout": timeout, "catch_up": bool(j.get("catch_up", False))}
    return out, bad


# ------------------------------------------------------------------------------------------------ state
def _jdir(ctx, app: str, env: str) -> Path:
    return ctx.env_dir(app, env) / "jobs"


def history(p, ctx, app: str, env: str, job: str, n: int = 20) -> list[dict]:
    if not JOB_NAME_RE.match(str(job)):        # it is a file's name
        raise JobError(f"invalid job name {str(job)[:40]!r}")
    f = _jdir(ctx, app, env) / f"{job}.jsonl"
    out = []
    tail = getattr(p, "tail_lines", None)
    with contextlib.suppress(OSError):
        lines = tail(f) if tail is not None else safefs.read_text(f, errors="replace").splitlines()
        for line in lines[-max(1, n):]:
            with contextlib.suppress(ValueError, RecursionError):
                rec = json.loads(line)
                if isinstance(rec, dict):
                    out.append(rec)
    return out


def _state_file(ctx, app: str, env: str, job: str) -> Path:
    return _jdir(ctx, app, env) / f"{job}.state.json"


def kept_state(p, ctx, app: str, env: str, job: str, look: bool = False) -> dict:
    """What decides whether a slot or a run of this job may start (jobstate.py). A job that has none yet (it comes from 0.27 or before), or
    whose file is damaged or lost, gets it from its history; `look`: the history is asked besides, for an older release may have written it."""
    why, st = "", None
    try:
        st = jobstate.parse(safefs.read_bounded(_state_file(ctx, app, env, job)))
    except FileNotFoundError:
        pass
    except (jobstate.Damaged, safefs.Unreadable) as e:       # Unreadable: a FIFO, a directory, far too large
        why = str(e)
    if st is not None and not look:
        return st
    old, ended = jobstate.replay(p.tail_lines(_jdir(ctx, app, env) / f"{job}.jsonl"), int(p.now() // 60), alone=st is None)
    if st is not None:
        return jobstate.merge(st, old, ended)
    if why:                  # its history is whole or not (replay): the slots nobody can speak for count as used
        p.log("warn", "a scheduled job's state was damaged and is made again from its history", app=app, env=env, job=job, error=why)
        if p.once_per(ctx, app, env, f"job-state:{job}", 3600):
            ctx.event("job.state_rebuilt", app=app, env=env, job=job, why=why)
        if not old["spans"]:
            jobstate.raise_floor(old, int(p.now() // 60))
    return old


@contextlib.contextmanager
def _keeping(p, ctx, app: str, env: str, job: str, look: bool = False):
    """The job's state for a change, written whole when the block ends well. The tick, a run and a teardown each change it."""
    f = _state_file(ctx, app, env, job)
    f.parent.mkdir(parents=True, exist_ok=True)
    with p.flocked(f.with_name(f".{job}.state.lock")):
        was = None
        with contextlib.suppress(OSError):
            was = safefs.read_bounded(f)
        st = kept_state(p, ctx, app, env, job, look)
        yield st
        if (now := jobstate.dump(st)).encode() != was:
            p.write_atomic(f, now)


def _record(p, ctx, app: str, env: str, job: str, rec: dict) -> dict:
    """One record in the job's history, and what follows from it in the job's state: a start before it is anywhere else, so that nothing runs
    that is not known; an outcome after it is on record, so that no run is closed without one."""
    f = _jdir(ctx, app, env) / f"{job}.jsonl"
    f.parent.mkdir(parents=True, exist_ok=True)
    rec = {"ts": p.iso(), "job": job, **rec}
    start = rec.get("result") == "started"
    if start:
        with _keeping(p, ctx, app, env, job, look=True) as st:
            jobstate.fold(st, rec)
    try:
        p.rotate_history(f, max_bytes=512_000, keep_lines=500)
        p.append_jsonl(f, rec)
    except Exception:
        if start:
            with contextlib.suppress(OSError), _keeping(p, ctx, app, env, job) as st:
                jobstate.undo(st, rec["run"])
        raise
    if not start and rec.get("result") in (*jobstate.RUNS, "retrying"):
        with _keeping(p, ctx, app, env, job) as st:
            jobstate.fold(st, rec)
    return rec


def live_jobs(p, ctx, app: str, env: str) -> tuple[dict | None, dict]:
    """(the live release's spec, its jobs) of an environment."""
    act = ctx.active(app, env)
    if not act or p.PREVIEW_RE.match(env):
        return None, {}
    spec = p.spec_as_stored(ctx, app, env, act["release"]) or {}
    if spec.get("release") != act["release"] or not spec.get("env_config", {}).get("enabled", True):
        return None, {}
    return spec, dict((spec.get("meta") or {}).get("jobs") or {})


# ------------------------------------------------------------------------------------------------- tick
def _launch_unit(p, app: str, env: str, job: str, minute: int, trigger: str, timeout: int) -> str:
    """Start one run as a transient systemd unit: its own cgroup, journal, timeout and lifetime."""
    unit = UNIT.format(app=app, env=env, job=job, stamp=dt.datetime.fromtimestamp(minute * 60, dt.timezone.utc)
                       .strftime("%Y%m%d%H%M"))
    pctl_bin = os.environ.get("PAAS_PCTL_BIN", "/usr/local/sbin/pctl")
    cmd = ["systemd-run", "--no-block", "--collect", "--quiet", f"--unit={unit}",
           f"--description=scheduled job {app}/{env}/{job}",
           "--property=After=docker.service", "--property=Wants=docker.service",      # Requires: systemd drops the run without a word
           f"--property=RuntimeMaxSec={timeout + 120}", "--property=NoNewPrivileges=yes",
           "--property=ProtectHome=yes", "--property=PrivateTmp=yes", "--property=UMask=0077",
           "--setenv=DOCKER_CONFIG=/etc/paas/docker", "--setenv=HOME=/var/lib/paas-home", "--setenv=PYTHONNOUSERSITE=1",
           pctl_bin, "jobs", "exec", app, env, job, "--slot", str(minute), "--trigger", trigger]
    r = p.run(cmd, check=False, timeout=30)
    if r.returncode != 0:
        raise JobError(f"systemd-run refused {unit}: {(r.stderr or '').strip()[:200]}")
    return unit


def _launch_inline(p, app: str, env: str, job: str, minute: int, trigger: str, timeout: int) -> str:
    """Without systemd (development hosts): a detached child process."""
    cmd = [sys.executable, "-I", str(Path(p.__file__).resolve()), "jobs", "exec", app, env, job,   # -I: no user site
           "--slot", str(minute), "--trigger", trigger]
    subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)
    return f"pid:{app}/{env}/{job}"


def default_launcher():
    return _launch_unit if shutil.which("systemd-run") and Path("/run/systemd/system").is_dir() else _launch_inline


def this_server() -> str:
    """Whose state this is: a mark made from the machine's id, which systemd asks not to be written down itself."""
    with contextlib.suppress(OSError):
        if mid := safefs.read_text("/etc/machine-id").strip():
            return hashlib.sha256(b"paas-jobs:" + mid.encode()).hexdigest()[:16]
    return "unknown"


def from_a_copy(p, ctx) -> None:
    """The state tree was just put back from a backup, or taken over from another server: what ran after the copy was made is written nowhere
    here. The next tick starts none of the slots up to its own minute (J-01's other half: they looked missed, and the newest ran again)."""
    f = ctx.state / "jobs" / "tick.json"
    f.parent.mkdir(parents=True, exist_ok=True)
    with p.flocked(f.with_suffix(".lock")):
        p.write_atomic(f, json.dumps({**(p.read_json(f, {}) or {}), "host": "a copy"}))


def _account(p, ctx, app: str, env: str, name: str, j: dict, rid: str, minute: int, gap_from: int, copied: dict | None, host: str,
             out: dict) -> tuple[int, str] | None:
    """What is written down of the slots of a job that nobody started in time; (slot, trigger) of the one to start now, if any."""
    st = kept_state(p, ctx, app, env, name)
    fresh = copied is not None and st["host"] != host
    cron, tz = Cron(j["schedule"]), _tz(j.get("timezone"))
    missed = missed_slots(cron, tz, gap_from, minute)
    if missed and missed[0] < minute - MAX_GAP and not history(p, ctx, app, env, name, 1):
        with contextlib.suppress(OSError, ValueError, TypeError, KeyError):      # a job that came with the live release
            since = int(p.parse_iso(ctx.active(app, env)["since"]) // 60)
            missed = [m for m in missed if m >= since]
    due = slot_matches(cron, minute, tz)
    # a slot with a run record was not missed (a tick that crashed after launching it)
    missed = [m for m in missed if not jobstate.used(st, m) and str(m) not in st["tries"]]
    if fresh:
        with _keeping(p, ctx, app, env, name) as st:
            jobstate.raise_floor(st, copied["minute"])
            st["host"] = host
        missed, due = [*missed, *([minute] if due and minute <= copied["minute"] else [])], due and minute > copied["minute"]
    if missed:
        caught = bool(j.get("catch_up")) and not due and not fresh
        _record(p, ctx, app, env, name, {"result": "missed", "slots": len(missed), "first": p.iso(missed[0] * 60), "last": p.iso(missed[-1] * 60),
                                         "release": rid, **({"unknown": True, "why": COPIED} if fresh else {})})
        ctx.event("job.missed", app=app, env=env, job=name, slots=len(missed), since=p.iso(missed[0] * 60), catch_up=caught,
                  **({"unknown": True} if fresh else {}))
        out["missed"].append(f"{app}/{env}/{name}: {len(missed)}")
        if caught:
            return missed[-1], "catch-up"
    if due:
        return minute, "schedule"
    slot = retry_slot(p, ctx, app, env, name, minute)
    return (slot, "retry") if slot is not None else None                          # it never started: safe


COPIED = ("this server was made from a copy of another one's state (a restore, or a takeover): whether they ran there is not known here, so none "
          "of them is started again by itself; run it by hand if it should")


def _tick_job(p, ctx, app: str, env: str, name: str, j: dict, rid: str, minute: int, gap_from: int, was: dict, now: dict, out: dict, launch) -> None:
    if "host" not in was and _state_file(ctx, app, env, name).exists():
        with _keeping(p, ctx, app, env, name, look=True):           # an older release was at work here since: what it ran counts
            pass
    settled = settle_runs(p, ctx, app, env, name)
    out.setdefault("settled", []).extend(f"{app}/{env}/{name}: {r['result']}" for r in settled)
    start = _account(p, ctx, app, env, name, j, rid, minute, gap_from, now.get("copied"), now["host"], out)
    if start is None:
        return
    slot, trigger = start
    try:
        launch(p, app, env, name, slot, trigger, int(j["timeout"]))
    except Exception as e:              # noqa: BLE001 - recorded, so the slot is tried again (retry_slot)
        never_started(p, ctx, app, env, name, slot, trigger, rid, f"its unit could not be started: {e}")
        raise
    if trigger == "retry":              # its own record comes from its unit; the next try counts from here
        _record(p, ctx, app, env, name, {"result": "retrying", "slot": p.iso(slot * 60), "release": rid})
    out["started"].append(f"{app}/{env}/{name}" + (" (retry)" if trigger == "retry" else ""))


def tick(p, ctx, now: float | None = None, launch=None) -> dict:
    """One pass of paas-jobs.timer: start what is due this minute, account for minutes the host missed."""
    now = p.now() if now is None else now
    launch = launch or default_launcher()
    minute = int(now // 60)
    sfile = ctx.state / "jobs" / "tick.json"
    out = {"minute": minute, "started": [], "missed": [], "errors": []}
    with p.flocked(sfile.with_suffix(".lock")):           # no link, no FIFO
        was = p.read_json(sfile, {}) or {}
        last, clock = was.get("minute"), was.get("clock")
        step = clockmod.note(p, was, now)                      # did it jump forward? Whoever deletes by age asks
        host, copied = this_server(), was.get("copied")
        if was.get("host", host) != host:                      # a restore or a takeover (from_a_copy), or a disk put into another machine
            copied = {"minute": minute, "at": p.iso(now)}
            out["copied"] = True
            ctx.event("jobs.from_a_copy", last=p.iso(last * 60) if isinstance(last, int) else None)
        if isinstance(last, int) and last > minute + CLOCK_AHEAD:
            # a tick ran while the clock was ahead. Up to 0.25 every tick after the correction said "already", and no job ran
            # until real time had caught up; a slot that ran while it was wrong still runs only once (execute)
            clock = {"ts": p.iso(now), "minutes": last - minute}
            out["clock"] = clock
            ctx.event("jobs.clock_back", minutes=last - minute, was=p.iso(last * 60))
            last = None
        if isinstance(last, int) and last >= minute:
            out["already"] = True                      # the timer fired twice in a minute: nothing to do
            return out
        gap_from = minute - 1 if not isinstance(last, int) else max(last, minute - 1 - LONG_GAP)
        state = {"minute": minute, "at": p.iso(now), "host": host, **step, **({"clock": clock} if clock else {}),
                 **({"copied": copied} if isinstance(copied, dict) and isinstance(copied.get("minute"), int) else {})}
        for app, env in p.all_active(ctx):
            try:
                spec, jobs = live_jobs(p, ctx, app, env)
            except Exception as e:                      # noqa: BLE001 - one broken environment never stops the rest
                out["errors"].append(f"{app}/{env}: {type(e).__name__}: {e}"[:200])
                continue
            for name, j in sorted(jobs.items()):
                try:
                    _tick_job(p, ctx, app, env, name, j, spec["release"], minute, gap_from, was, state, out, launch)
                except Exception as e:                  # noqa: BLE001
                    out["errors"].append(f"{app}/{env}/{name}: {e}"[:200])
        p.write_atomic(sfile, json.dumps(state))
    return out


def missed_slots(cron: Cron, tz, after: int, before: int) -> list[int]:
    """The slots strictly between two minutes, oldest first. Until 0.25 only the last 24 hours were looked at: a weekly job
    whose Sunday fell into a weekend with the server off was not run, not recorded as missed and not told."""
    recent = max(after, before - 1 - MAX_GAP)
    out, m = [], after
    while m < recent and len(out) < LONG_SLOTS:
        m = next_slot(cron, m, tz, horizon_days=(recent - m) // 1440 + 1)
        if m is None or m > recent:
            break
        out.append(m)
    return out + [m for m in range(recent + 1, before) if slot_matches(cron, m, tz)]


def never_started(p, ctx, app: str, env: str, job: str, slot: int | None, trigger: str, release: str, why: str) -> dict:
    """Record a slot whose command never ran: retry_slot tries it again. It was only a line in a unit's output."""
    slot_iso = p.iso(slot * 60) if slot is not None else None
    rec = _record(p, ctx, app, env, job, {"result": "not_started", "slot": slot_iso, "trigger": trigger, "release": release,
                                          "retry_safe": True, "why": p.redact(why)[:400]})
    if p.once_per(ctx, app, env, f"job-not-started:{job}:{slot_iso}", 86400):
        ctx.event("job.failed", app=app, env=env, job=job, exit=None, seconds=0, release=release, timed_out=False,
                  trigger=trigger, error=rec["why"], retry_safe=True)
    return rec


def check_release(paas: dict, compose: dict | None, env: str, preview: bool) -> tuple[dict | None, list[str]]:
    """The release step of one environment (docs/jobs.md, "Release command"): a command run once on a new release's
    image, with its secrets and network, after the images are on the host and before anything starts or switches.
    It is where a database migration goes. A failure stops the deploy and the release keeps serving."""
    raw = paas.get("release")
    if raw is None:
        return None, []
    if not isinstance(raw, dict):
        return None, ["release: a [release] table with command = [...]"]
    extra = sorted(set(raw) - RELEASE_KEYS)
    if extra:
        return None, [f"release: keys not allowed: {extra}"]
    try:
        cmd = raw.get("command")
        if isinstance(cmd, str):
            raise JobError("command is a list of arguments, like [\"npx\", \"prisma\", \"migrate\", \"deploy\"]: no "
                           "shell is used")
        if not isinstance(cmd, list) or not 1 <= len(cmd) <= MAX_ARGS or \
                not all(isinstance(a, str) and 0 < len(a) <= MAX_ARG and "\x00" not in a for a in cmd):
            raise JobError(f"command: a list of 1 to {MAX_ARGS} non-empty strings")
        svc = raw.get("service") or paas.get("route_service")
        if not isinstance(svc, str) or (compose and svc not in (compose.get("services") or {})):
            raise JobError(f"service {svc!r} is not in compose.yaml")
        envs = raw.get("envs")
        declared = {e for e in (paas.get("env") or {}) if e != "preview"}
        if envs is not None and (not isinstance(envs, list) or not envs or not all(isinstance(e, str) for e in envs)):
            raise JobError("envs: a list of environment names")
        for e in envs or []:
            if e not in declared:
                raise JobError(f"envs: no environment {e!r} in paas.toml")
        if "previews" in raw and not isinstance(raw["previews"], bool):
            raise JobError("previews: true or false")
        timeout = parse_duration(raw.get("timeout"))
        if timeout > RELEASE_TIMEOUT_MAX:
            raise JobError("timeout: at most 1h (a deploy waits for it)")
    except JobError as e:
        return None, [f"release: {e}"]
    if preview and not raw.get("previews", False):
        return None, []
    if not preview and envs is not None and env not in envs:
        return None, []
    return {"command": list(cmd), "service": svc, "timeout": timeout}, []


# ------------------------------------------------------------------------------------- release-step ledger
# A release command (a migration, as a rule) changes the database; running it twice is not always harmless (a data
# migration, a seed, a one-off notification), and a run that was cut off half way (pctl killed, the host lost power) may
# have done part of its work. Up to 0.18 a rollback re-ran the older release's command and a retry re-ran an
# interrupted one blindly (0.19 audit). The ledger (fsync'd, one line per transition) says, per environment and
# release, whether the command started, finished or failed, so that:
#   * a command that finished is never run again for that release: rollbacks and re-deploys skip it;
#   * a command that started and never finished holds the deploy for a person: rerun it, or mark it done;
#   * a release that was once active ran its command then (releases from before the ledger), so rollbacks skip it.
LEDGER = "release-steps.jsonl"


def ledger_path(ctx, app: str, env: str):
    return ctx.env_dir(app, env) / LEDGER


class LedgerUnreadable(JobError):
    """The ledger (or the release history a first run is told from) is there but cannot be read: too large, a FIFO,
    a directory. Up to 0.21.0 it read as empty, so a command that had finished could be run again."""


def _lines(p, path: Path) -> list[str]:
    """The ledger's lines through pctl's bounded reader (a FIFO or a huge file planted there must not hang root).
    A ledger that is there but cannot be read raises LedgerUnreadable: it is never taken for an empty one."""
    f = getattr(p, "read_lines", None)
    if f is None:
        return safefs.read_text(path).splitlines() if path.exists() else []
    try:
        return f(path, strict=True)
    except OSError as e:
        raise LedgerUnreadable(f"the release-command ledger {path} cannot be read ({e.strerror or e}): nothing is run, "
                               "skipped or marked from it until it is a readable file again") from e


# The ledger's witnesses (docs/jobs.md "Release command"). The ledger lives in the state tree, which
# the console broker can write: a broker taken over could delete it (together with the release history) or rewrite
# its last line, and a finished migration would read as never run, or as failed, and run again. So every transition
# is also kept where the broker cannot change it:
#   * the mirror: /var/lib/paas-ledger/<app>/<env>.jsonl, root's own (mode 0700, outside every ReadWritePaths of the
#     broker), written by every process that runs outside the broker's sandbox (reconcile, autodeploy, the job runner,
#     the watchdog, the CLI as root); kept for as long as the ledger is;
#   * the journal: SYSLOG_IDENTIFIER=paas-ledger, sent by every writer and stored by journald with the sender's uid
#     and unit, which the sender cannot set (docs/audit.md); kept for the journal's retention (30 days with
#     host/files/journald-paas.conf, less if the journal is filled faster). Every local process can send to journald,
#     so a record is a witness only when root sent it from outside the broker: no transition is written inside
#     the broker since Bridge's rollbacks and canary switches run as root units (rootcall.py), and step_mark refuses
#     to write one there.
# Before a release command is run, skipped or resolved, the ledger file is read against both:
#   * a witness says it finished (done, resolved-done)           -> it is not run again, whatever the file says now;
#   * the witnesses' newest record of it differs from the file's -> held for a person (the file was changed outside
#                                                                   pctl, or a write was lost between the copies);
#   * a witness is there but cannot be read                       -> held: missing evidence is not "never ran";
#   * no witness has a record of it (older than the witnesses)    -> the file decides, as before.
# A witness only ever holds or skips: it never makes a command run. What it cannot do: tell a record root wrote for a
# real run from one root's own code wrote wrongly; keep a transition whose mirror write failed beyond the journal's
# retention.
FINISHED = ("done", "resolved-done")
MIRROR_MAX = 256 * 1024 * 1024
UNTRUSTED_SENDERS = frozenset({"paas-console-broker.service"})     # root, but the broker: never a ledger writer


def trusted_sender(src: dict) -> bool:
    """Is a journal record a witness? Only root's, sent from outside the broker. journald takes the uid from
    the kernel's credentials and the unit from the sender's cgroup; on a systemd host a record without a unit (the
    sender was gone before journald looked) is not trusted either."""
    if str((src or {}).get("uid")) != "0":
        return False
    unit = (src or {}).get("systemd_unit")
    if unit in UNTRUSTED_SENDERS:
        return False
    return bool(unit) or not os.path.isdir("/run/systemd/system")


class WitnessUnreadable(JobError):
    """A witness is there but its record of a release command could not be read."""


class JournalWitness:
    def __init__(self, socket_path: str | None = None, timeout: float = 120.0):
        import auditlog
        self.auditlog = auditlog
        self.socket_path = socket_path or auditlog.JOURNAL_SOCKET
        self.timeout = timeout

    def available(self) -> bool:
        """journald runs here (its socket is under /run/systemd, which the broker cannot write)."""
        return os.path.exists(self.socket_path)

    def fields(self, scope: str, app: str, env: str, rec: dict, mirrored: bool = False) -> dict:
        return {"PAAS_STATE": scope, "PAAS_LEDGER": f"{app}/{env}", "PAAS_RELEASE": str(rec.get("release", "")),
                "PAAS_PHASE": str(rec.get("phase", "")), "PAAS_MIRRORED": "1" if mirrored else "0"}

    def send(self, scope: str, app: str, env: str, rec: dict, mirrored: bool = False) -> bool:
        for _ in range(2):
            if self.auditlog.send(rec, self.socket_path, self.auditlog.LEDGER_IDENTIFIER,
                                  self.fields(scope, app, env, rec, mirrored)):
                return True
        return False

    def argv(self, scope: str, app: str, env: str, rid: str) -> list[str]:
        return ["journalctl", "--no-pager", "-o", "json", "--output-fields=MESSAGE,_SYSTEMD_UNIT,_UID,_COMM",
                f"SYSLOG_IDENTIFIER={self.auditlog.LEDGER_IDENTIFIER}", f"PAAS_STATE={scope}",
                f"PAAS_LEDGER={app}/{env}", f"PAAS_RELEASE={rid}"]

    def lines(self, argv: list[str]):
        """journalctl's output, one line at a time (constant memory however many records were sent for a release);
        stopped after `timeout` seconds. Raises WitnessUnreadable when journalctl fails or is stopped."""
        import threading
        try:
            proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
        except OSError as e:
            raise WitnessUnreadable(f"journalctl cannot be run ({e.strerror or e})") from e
        timer = threading.Timer(self.timeout, proc.kill)
        timer.start()
        try:
            yield from proc.stdout
            err = proc.stderr.read()[-200:]
            rc = proc.wait()
        finally:
            timer.cancel()
            with contextlib.suppress(OSError):
                proc.kill()
            for pipe in (proc.stdout, proc.stderr):
                with contextlib.suppress(OSError):
                    pipe.close()
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                proc.wait(timeout=5)
        if rc != 0:
            raise WitnessUnreadable(f"journalctl exited {rc}{' (stopped after ' + str(int(self.timeout)) + ' s)' if rc < 0 else ''}"
                                    f"{': ' + err.strip() if err.strip() else ''}")

    def records(self, scope: str, app: str, env: str, rid: str):
        """The journal's records of one release command, oldest first, each with "source" (the sending unit, uid and
        command as journald saw them)."""
        for line in self.lines(self.argv(scope, app, env, rid)):
            with contextlib.suppress(ValueError, TypeError, RecursionError):
                j = json.loads(line)
                rec = json.loads(j.get("MESSAGE"))
                if isinstance(rec, dict) and rec.get("release") == rid:
                    rec["source"] = {k.lstrip("_").lower(): j.get(k) for k in ("_SYSTEMD_UNIT", "_UID", "_COMM") if k in j}
                    yield rec


WITNESS = JournalWitness()


def witness_scope(ctx) -> str:
    """Which platform's ledger a journal record belongs to: its state directory (one per host in practice; a test's
    or a second installation's scratch tree never meets the host's records)."""
    import hashlib
    return hashlib.sha256(str(Path(ctx.state).resolve()).encode()).hexdigest()[:16]


def mirror_path(ctx, app: str, env: str) -> Path:
    return mirror_dir(ctx) / app / f"{env}.jsonl"


def _own_dir(d: Path) -> None:
    d.mkdir(mode=0o700, exist_ok=True)
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise OSError(f"{d} is not a private directory of this user")


def mirror_append(ctx, app: str, env: str, rec: dict) -> None:
    path = mirror_path(ctx, app, env)
    _own_dir(path.parent.parent)
    _own_dir(path.parent)
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"{path} is not a regular file")
        safefs.append_whole(fd, (json.dumps(rec, default=str) + "\n").encode())
    finally:
        os.close(fd)


def mirror_records(ctx, app: str, env: str, rid: str):
    """The mirror's records of one release command, oldest first. Raises WitnessUnreadable for a mirror that is there
    but is not a readable regular file of root's."""
    path = mirror_path(ctx, app, env)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return
    except OSError as e:
        raise WitnessUnreadable(f"the ledger's mirror {path} cannot be read ({e.strerror or e})") from e
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > MIRROR_MAX:
        os.close(fd)
        raise WitnessUnreadable(f"the ledger's mirror {path} is not a regular file under {MIRROR_MAX >> 20} MiB")
    with os.fdopen(fd, "rb") as f:
        for raw in f:
            with contextlib.suppress(ValueError, RecursionError):
                rec = json.loads(raw)
                if isinstance(rec, dict) and rec.get("release") == rid:
                    yield {**rec, "source": {"mirror": str(path)}}


def witness_summary(ctx, app: str, env: str, rid: str) -> dict:
    """{"finished": the first done/resolved-done record of either witness since the data was last restored, "last": the
    newest record of either (by its "at" stamp), "count", "witnesses": which were consulted}. Raises WitnessUnreadable."""
    out = {"finished": None, "last": None, "count": 0, "witnesses": [], "ignored": []}
    back = None
    sources = [("mirror", mirror_records(ctx, app, env, rid))]
    if WITNESS.available():
        sources.append(("journal", WITNESS.records(witness_scope(ctx), app, env, rid)))
    for name, recs in sources:
        out["witnesses"].append(name)
        for rec in recs:
            if name == "journal" and not trusted_sender(rec.get("source")):
                out["ignored"].append(_who(rec))          # sent by someone who may not write the ledger
                continue
            out["count"] += 1
            if rec.get("phase") in (RESTORED, DELETED) and _at(rec) >= _at(back or {}):
                back = rec
            if rec.get("phase") in FINISHED and (out["finished"] is None or back and _at(out["finished"]) < _at(back)):
                out["finished"] = rec
            if out["last"] is None or _at(rec) > _at(out["last"]):
                out["last"] = rec
    if back and _at(out["finished"] or {}) <= _at(back):     # what it finished went with the data that was put back
        out["finished"] = None
    return out


def _at(rec: dict) -> int:
    with contextlib.suppress(TypeError, ValueError):
        return int(rec.get("at") or 0)
    return 0


def _same(a: dict | None, b: dict | None) -> bool:
    return bool(a and b) and all(a.get(k) == b.get(k) for k in ("phase", "ts", "run", "at"))


def _who(rec: dict) -> str:
    src = rec.get("source") or {}
    if src.get("mirror"):
        return "root's mirror of the ledger"
    return src.get("systemd_unit") or (f"uid {src['uid']}" if src.get("uid") is not None else "an unknown sender")


def witnessed_state(p, ctx, app: str, env: str, rid: str, settle: bool = True) -> tuple[dict | None, str | None]:
    """(the release's newest ledger entry, why it is held or None), the file read against its witnesses.
    When they disagree and the witnesses' newest record is a start, its container settles it as it settles a start
    in the file: still running is held as running (nobody may rerun it or mark it done meanwhile), an exit code
    is written to all three copies. Raises LedgerUnreadable for a ledger file that is there but cannot be read."""
    st = step_state(p, ctx, app, env, rid)
    try:
        w = witness_summary(ctx, app, env, rid)
    except WitnessUnreadable as e:
        return st, (f"cannot be checked against its witnesses ({e}): whether it already ran cannot be told, "
                    "so nothing is run")
    if w["ignored"] and settle:
        log = getattr(p, "log", None) or (lambda *a, **k: None)
        log("warn", "release-command records in the journal from senders that may not write the ledger were ignored",
            app=app, env=env, release=rid[:12], senders=sorted(set(w["ignored"]))[:5], count=len(w["ignored"]))
    fin = w["finished"]
    if fin is not None:
        if (st or {}).get("phase") in FINISHED:
            return st, None
        return ({**fin, "witnessed": f"recorded as finished by {_who(fin)}; the ledger file says "
                                     f"{(st or {}).get('phase') or 'nothing'}"}, None)
    last = w["last"]
    if last is None or _same(st, last):
        return st, None
    if settle and last.get("phase") == "started" and last.get("container"):
        seen = settle_from_container(p, ctx, app, env, rid, {k: v for k, v in last.items() if k != "source"})
        if seen.get("running"):
            return seen, None                      # decided as a running start: held, and not resolvable yet
        if seen.get("phase") != "started" or "exit" not in seen:
            return witnessed_state(p, ctx, app, env, rid, settle=False)   # settled into all three copies
    said = f"{st.get('phase')} on {st.get('ts')}" if st else "nothing (no entry, or no ledger file)"
    return st, (f"is recorded differently by the ledger file ({said}) and by {_who(last)} (last: {last.get('phase')} on "
                f"{last.get('ts')}): the file was changed outside pctl, or a write was lost; check the database, then: "
                f"pctl release-step rerun {app} {env} --release {rid[:12]}, or done instead of rerun")


def step_state(p, ctx, app: str, env: str, rid: str) -> dict | None:
    """The newest ledger entry of one release ({"phase": started|done|failed|resolved-*, ...}), or None.
    Raises LedgerUnreadable for a ledger that is there but cannot be read."""
    last = None
    for line in _lines(p, ledger_path(ctx, app, env)):
        with contextlib.suppress(ValueError, RecursionError):
            rec = json.loads(line)
            if isinstance(rec, dict) and rec.get("release") == rid:
                last = rec
    return last


def waits_for_person(p, ctx, app: str, env: str, rid: str) -> str | None:
    """Why the release command of `rid` waits for a person, read from the ledger alone (nothing is settled, no container is
    asked): for reconcile's decision, status and the doctor. A start that never ended is step_decision's to judge."""
    try:
        st = step_state(p, ctx, app, env, rid) or {}
    except LedgerUnreadable as e:
        return str(e)
    if st.get("phase") == "interrupted":
        return (f"its release command was stopped part way on {st.get('ts')}"
                f"{' (exit ' + str(st['exit']) + ')' if 'exit' in st else ''}: it may have done part of its work")
    if st.get("phase") == RESTORED:
        return f"its release command finished, but {st.get('what')} was put back to a state from before it on {st.get('ts')}"
    return None


LEDGER_COMPACT_BYTES = 4 * 1024 * 1024


def newest_per_release(lines: list[str]) -> list[str]:
    """The ledger compacted: the newest entry of every release, in the order they were written. step_state reads only
    the newest entry of a release, so the decisions read from the ledger are the same before and after."""
    newest: dict[str, int] = {}
    keep: list[str] = []
    for line in lines:
        with contextlib.suppress(ValueError, RecursionError):
            rec = json.loads(line)
            if isinstance(rec, dict) and isinstance(rec.get("release"), str):
                newest[rec["release"]] = len(keep)
                keep.append(line)
    wanted = set(newest.values())
    return [line for i, line in enumerate(keep) if i in wanted]


def step_mark(p, ctx, app: str, env: str, rid: str, phase: str, **kv) -> None:
    if not writes_mirror():  # inside the broker: Bridge's changes run as root units (rootcall.py), so nothing here
        raise JobError(f"{app}/{env}: release {rid[:12]}: the ledger is not written from inside the broker "
                       f"({phase}); its changes run as root units")
    path = ledger_path(ctx, app, env)
    rot = getattr(p, "rotate_history", None)
    if rot is not None:     # grows with every release; compacted, never cut (a dropped "done" could run again)
        rot(path, max_bytes=LEDGER_COMPACT_BYTES, keep=newest_per_release)
    rec = {"ts": p.iso(), "at": time.time_ns(), "release": rid, "phase": phase, **kv}
    red = getattr(p, "redact", None)
    copy = json.loads(red(json.dumps(rec, default=str))) if red else json.loads(json.dumps(rec, default=str))
    log = getattr(p, "log", None) or (lambda *a, **k: None)
    mirrored = False
    try:                     # the witnesses first: a crash in between then holds the step instead of losing a "done"
        mirror_append(ctx, app, env, copy)
        mirrored = True
    except OSError as e:
        if phase == "started":       # nothing has run yet: a start that root cannot witness does not happen
            raise JobError(f"the release command's start cannot be written to the ledger's mirror "
                           f"{mirror_path(ctx, app, env)} ({e}): it is not run") from e
        log("warn", "release-command transition not written to the ledger's mirror: the next decision on it is "
            "held", app=app, env=env, release=rid[:12], phase=phase, error=str(e)[:200])
    if WITNESS.available() and not WITNESS.send(witness_scope(ctx), app, env, copy, mirrored):
        log("warn", "release-command transition did not reach the journal", app=app, env=env, release=rid[:12],
            phase=phase)
    p.append_jsonl(path, rec)


# An execution identity. "started" names the run and its container. The command's container is
# kept after it exits (no --rm) until its exit code is read, because Docker removes an --rm container together with
# its exit code, and a command whose pctl was killed keeps running on its own (measured: compose killed, the container
# ran on and vanished at exit). So a run that was cut off can be told apart later:
#   still running             -> left to end; the next deploy waits for it (let_end), nobody may rerun it or mark it done while it runs
#   exited 0                  -> it finished: recorded as done from the exit code, never run again
#   stopped from outside      -> held for a person: it stopped part way (a signal's code, out of memory, or any code at
#                                all after pctl itself was told to stop, by Ctrl-C or systemd: the command is told the same)
#   exited with 255           -> held as well: Docker gives that code to a container that was running when the server went down
#   exited with another code  -> it failed on its own: recorded as failed, like a failure pctl saw
#   made and never started    -> it never ran: recorded as failed, and run by the next deploy
#   no container left         -> held for a person (nothing to tell what happened)
INTERRUPTED_EXITS = (129, 130, 131, 137, 143)            # SIGHUP, SIGINT (Ctrl-C), SIGQUIT, SIGKILL, SIGTERM
UNKNOWN_EXIT = 255                         # Docker's own, for a container whose end it did not see (moby, daemon.go restore)
NEVER_RAN = "its container was made and never started: the command never ran"
DOCKER_BACK = 120                          # seconds: for this long a run whose command lost Docker waits to hear of its container
RESTORED = "data-restored"                 # the data is from before this release's command finished
DELETED = "data-deleted"                   # a preview ended with its data: the command runs again when it comes back
CUT_OFF = ("started", "interrupted", RESTORED)   # phases a person resolves (rerun | done); "interrupted" since 0.21


def ended(st: dict, seen: dict) -> tuple[str, dict]:
    """(phase, what the ledger says with it) of a release command that was cut off from its pctl: from its "started" entry and what
    Docker says of its container, which does not run. Up to 0.26 a container that was made and never started had "exited 0": the
    migration counted as done, and the release went live without it (R14-334); and one that Ctrl-C or a power cut had ended (130,
    255) had failed on its own, so half a migration was run again by itself, a second after the Ctrl-C (R14-336)."""
    if seen["state"] == "created":
        return "failed", {"settled": NEVER_RAN}
    part_way = st.get("told") or seen["oom"] or seen["exit"] in (*INTERRUPTED_EXITS, UNKNOWN_EXIT)
    phase = "interrupted" if part_way else "failed" if seen["exit"] else "done"
    return phase, {"exit": seen["exit"], "settled": "from the container's exit code", **({"oom": True} if seen["oom"] else {})}


def settle_from_container(p, ctx, app: str, env: str, rid: str, st: dict) -> dict:
    """A "started" entry checked against its container: the entry to decide on (maybe a new one written here)."""
    if not RUN_NAME.fullmatch(str(st.get("container") or "")):
        return st
    seen = job_probe(st["container"], p.run)
    if seen is None:
        return {**st, "silent": True}
    if seen["state"] == "gone":
        return st
    if seen["running"]:
        return {**st, "running": True}
    phase, more = ended(st, seen)
    if phase == "interrupted":
        return {**st, "exit": seen["exit"], "oom": seen["oom"]}
    step_mark(p, ctx, app, env, rid, phase, run=st.get("run"), **more)
    p.run(["docker", "rm", "-f", "-v", st["container"]], check=False)
    return step_state(p, ctx, app, env, rid) or st


def time_left(p, ctx, app: str, env: str, st: dict, job: str | None = None) -> float:
    """Seconds that are left of the time limit of a run whose pctl is gone: a release command's, or `job`'s. One whose start cannot be read has none."""
    meta = (p.stored_spec(ctx, app, env, str(st.get("release"))) or {}).get("meta") or {}
    table = meta.get("release_step") if job is None else (meta.get("jobs") or {}).get(job)
    limit = int((table or {}).get("timeout") or (RELEASE_TIMEOUT_MAX if job is None else TIMEOUT_MAX))
    try:
        return min(limit, limit - (p.now() - p.parse_iso(st.get("since") or st["ts"])))
    except (KeyError, TypeError, ValueError):
        return 0


def at_work(p, ctx, app: str, env: str) -> list[dict]:
    """The release commands of this environment that go on although the pctl that started them is gone: their ledger entries, with "left", the
    seconds they still have. Docker's silence counts as "it may be going on". The ledger file and root's mirror of it are both asked, so
    that a file somebody changed or removed hides none; one that cannot be read names none, and step_decision holds then."""
    lines: list[str] = []
    for path in (ledger_path(ctx, app, env), mirror_path(ctx, app, env)):
        with contextlib.suppress(LedgerUnreadable):
            lines += newest_per_release(_lines(p, path))
    out: dict[str, dict] = {}
    for st in map(json.loads, lines):
        cname = str(st.get("container") or "")
        if st.get("phase") == "started" and cname not in out and re.fullmatch(f"paas-release-{app}-{env}-[a-z0-9]+", cname):
            seen = job_probe(cname, p.run)
            if seen is None or seen["running"]:
                out[cname] = {**st, "left": time_left(p, ctx, app, env, st)}
    return list(out.values())


def let_end(p, ctx, app: str, env: str, say) -> None:
    """Before a deploy starts anything here: a release command that goes on without the pctl that started it has the rest of its time to end in,
    whichever release it belongs to, and how it ended is written down. So the deploy waits for it as that pctl did. Up to 0.26 the next pass of
    the watchdog stopped it in the middle of its work (R14-333). Raises JobError when Docker does not say."""
    for st in at_work(p, ctx, app, env):
        say(f"the command of release {st['release'][:12]} still runs in {st['container']}, though the pctl that started it is gone: waits for its end, "
            f"{max(0, round(st['left']))} s at most")
        seen, timed_out, _ = outlived(st["container"], p.run, time.monotonic() + st["left"], "")
        if seen is None:
            raise JobError(f"Docker does not say whether the release command of {st['release'][:12]} has ended ({st['container']})")
        if seen["state"] != "gone":
            phase, more = ("interrupted", {"exit": 124, "timed_out": True, "settled": "stopped, its time was over"}) if timed_out else ended(st, seen)
            step_mark(p, ctx, app, env, st["release"], phase, run=st.get("run"), **more)
            p.run(["docker", "rm", "-f", "-v", st["container"]], check=False)


def step_decision(p, ctx, app: str, env: str, rid: str, history: list[dict]) -> tuple[str, str]:
    """('run' | 'skip' | 'hold', why) for the release step of `rid` in this environment. Call with the deploy lock.
    A ledger, or a release history, that is there but cannot be read holds the step: missing evidence is not taken
    for "never ran"."""
    try:
        st, held = witnessed_state(p, ctx, app, env, rid)
        if held:
            return "hold", held
        if (st or {}).get("phase") == "started":
            st = settle_from_container(p, ctx, app, env, rid, st)
    except LedgerUnreadable as e:
        return "hold", str(e)
    phase = (st or {}).get("phase")
    if phase in FINISHED:
        return "skip", (f"it finished for this release on {st.get('ts')}; not run again"
                        f"{' (' + st['witnessed'] + ')' if st.get('witnessed') else ''}")
    if phase == "started" and st.get("running"):
        return "hold", (f"it started on {st.get('ts')} and is still running in {st.get('container')} although the pctl "
                        "that started it is gone: wait for it to end")
    if phase == "started" and st.get("silent"):
        return "hold", f"it started on {st.get('ts')}, and Docker does not say whether it still runs in {st.get('container')}"
    if phase == "started" and "exit" in st:
        return "hold", (f"it started on {st.get('ts')} and was stopped part way "
                        f"({'out of memory' if st.get('oom') else 'exit ' + str(st['exit'])}): it may have done part of "
                        "its work")
    if phase == "interrupted":
        return "hold", (f"it was stopped part way on {st.get('ts')} ({st.get('settled') or 'interrupted'}"
                        f"{', exit ' + str(st['exit']) if 'exit' in st else ''}{', out of memory' if st.get('oom') else ''}"
                        "): it may have done part of its work")
    if phase == RESTORED:
        return "hold", (f"it finished on {st.get('finished')}, but {st.get('what')} was put back on {st.get('ts')} to its state of "
                        f"{st.get('data_from')}: what the command did there is gone. Run it again (rerun), or say that the "
                        "restored data has it (done)")
    if phase == "started":
        return "hold", (f"it started on {st.get('ts')} and never reported back (pctl or the host stopped while it ran): "
                        "it may have done part of its work")
    if phase is None:
        strict = getattr(ctx, "history", None)
        try:
            if strict is not None:
                history = strict(app, env, strict=True)
        except TypeError:
            pass                                   # a context without strict reads (tests' stand-ins)
        except OSError as e:
            return "hold", (f"the release history of {app}/{env} cannot be read ({e.strerror or e}): whether this "
                            "release was active before (its command ran then) cannot be told, so nothing is run")
    if phase == DELETED:
        return "run", f"its data was deleted on {st.get('ts')}, with what the command had done there"
    if phase in ("failed", "resolved-rerun") or phase is None and not any(
            r.get("release") == rid and r.get("result") == "active" for r in history):
        return "run", "first run" if phase is None else ("a person asked for it to run again" if phase == "resolved-rerun"
                                                         else "its last run failed")
    return "skip", "this release was active before: its command ran then"


def data_restored(p, ctx, svc: dict, data_from: str, by: str, database: str | None = None) -> list[dict]:
    """A service's data (or one database of it) was put back to its state of `data_from`. The release commands of the
    environments bound to it that finished later are not in that data: each gets a `data-restored` entry, and its next
    deploy asks a person instead of skipping it (`rerun` used to answer "done, not cut off: nothing to decide").
    A command that finished before stays finished. Returns what was marked."""
    out, cut = [], _ts_ns(data_from)
    for app, env in p.all_active(ctx):
        rid = (ctx.active(app, env) or {}).get("release") or "-"
        binds = ((p.stored_spec(ctx, app, env, rid) or {}).get("meta") or {}).get("bindings") or {}
        if not any(b.get("service") == svc["name"] and (database is None or b.get("database") == database) for b in binds.values()):
            continue
        with p.locked(ctx):
            try:
                rows = [json.loads(x) for x in newest_per_release(_lines(p, ledger_path(ctx, app, env)))]
            except LedgerUnreadable as e:                 # the next deploy is held for the same reason
                out.append({"app": app, "env": env, "error": str(e)[:200]})
                continue
            for r in rows:
                if r.get("phase") in FINISHED and _at(r) > cut:
                    step_mark(p, ctx, app, env, r["release"], RESTORED, by=by, run=r.get("run"), finished=r.get("ts"),
                              data_from=data_from, what=f"{svc['name']}/{database}" if database else svc["name"])
                    out.append({"app": app, "env": env, "release": r["release"], "finished": r.get("ts")})
    return out


def data_deleted(p, ctx, app: str, env: str, ask: bool) -> None:
    """The environment was destroyed with its data: what its release commands did there is gone, and a release that comes back
    needs its command again. `ask`: part of what they did may be elsewhere (a database of a service stays), so a person
    says whether it runs; a preview's data was all its own."""
    try:
        rows = [json.loads(x) for x in newest_per_release(_lines(p, ledger_path(ctx, app, env)))]
    except LedgerUnreadable:                              # every later decision is held for that
        return
    for r in rows:
        if ask and r.get("phase") in FINISHED:
            step_mark(p, ctx, app, env, r["release"], RESTORED, by="destroy", run=r.get("run"), finished=r.get("ts"),
                      what="the data in its volumes", data_from="empty volumes (pctl destroy --purge-volumes)")
        elif not ask and r.get("phase") not in ("failed", "resolved-rerun", DELETED):
            step_mark(p, ctx, app, env, r["release"], DELETED, by="destroy", run=r.get("run"))


def databases_made(p, ctx, app: str, env: str, rid: str, since: dict[str, str | None]) -> None:
    """A database that was made after this release's command had finished does not have what the command did: an app and its database service were
    removed and set up again, and the release has the id that it had (R14-364). `since`: binding to the time its database was made, None where that
    is not known. All of them new: the command runs again. Some: a person says so, as after a restore."""
    with contextlib.suppress(LedgerUnreadable):               # the decision itself is held for that
        st = step_state(p, ctx, app, env, rid) or {}
        later = sorted(name for name, ts in since.items() if ts and _ts_ns(ts) > _at(st))
        if later and st.get("phase") in FINISHED:
            if len(later) == len(since):
                step_mark(p, ctx, app, env, rid, DELETED, by="deploy", run=st.get("run"))
            else:
                step_mark(p, ctx, app, env, rid, RESTORED, by="deploy", run=st.get("run"), finished=st.get("ts"), what=f"the database of {', '.join(later)}",
                          data_from="a new, empty database")


def _ts_ns(ts: str) -> int:
    return int(dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp() * 1e9)


def resolve_step(p, ctx, app: str, env: str, rid: str | None, action: str, by: str, after_restore: bool = False) -> str:
    """A person's decision on a command that was cut off (`pctl release-step rerun|done APP ENV`). The state is read
    and written under the deploy lock, so it cannot change between the check and the mark (0.19 read it before taking
    the lock: a "done" meant for one cut-off run could land on the next run, still going or failed)."""
    if action not in ("rerun", "done"):
        raise JobError(f"unknown decision {action!r}")
    with p.locked(ctx):
        rows = []
        for line in _lines(p, ledger_path(ctx, app, env)):      # LedgerUnreadable (a JobError) reaches the person
            with contextlib.suppress(ValueError, RecursionError):
                rec = json.loads(line)
                if isinstance(rec, dict):
                    rows.append(rec)
        if not rid:
            cut = [r.get("release", "") for r in reversed(rows)
                   if (step_state(p, ctx, app, env, r.get("release", "")) or {}).get("phase") in CUT_OFF]
            if not cut:
                raise JobError(f"{app}/{env}: no release command was cut off (pctl release-step status {app} {env})")
            rid = cut[0]
        st, held = witnessed_state(p, ctx, app, env, rid)
        if (st or {}).get("phase") == "started":
            st = settle_from_container(p, ctx, app, env, rid, st)
        if st and st.get("running"):
            raise JobError(f"{rid[:12]}: its release command is still running in {st.get('container')}: wait for it to end "
                           "(docker logs -f " + str(st.get("container")) + ")")
        if st and st.get("silent"):
            raise JobError(f"{rid[:12]}: Docker does not say whether its release command still runs in {st.get('container')}: try again when it answers")
        if (st or {}).get("witnessed"):
            raise JobError(f"{rid[:12]}: its release command finished ({st['witnessed']}): nothing to decide")
        if held:         # the ledger file and the journal disagree: the person decides, and both get the decision
            step_mark(p, ctx, app, env, rid, f"resolved-{action}", by=by, run=(st or {}).get("run"),
                      witness="the ledger file and the journal disagreed")
            return rid
        if st and after_restore and st.get("phase") in FINISHED and action == "rerun":
            step_mark(p, ctx, app, env, rid, RESTORED, by=by, run=st.get("run"), finished=st.get("ts"), data_from="an earlier time",
                      what="its database")                # restored by hand (pg_restore, a provider's copy): a person says so
        elif not st or st.get("phase") not in CUT_OFF:
            raise JobError(f"{rid[:12]}: its release command is {(st or {}).get('phase', 'not recorded')}, not cut off: "
                           "nothing to decide" + (". Was its database restored to an earlier state by hand? --after-restore"
                                                  if (st or {}).get("phase") in FINISHED else ""))
        step_mark(p, ctx, app, env, rid, f"resolved-{action}", by=by, run=st.get("run"))
    return rid


def tracked_step(p, ctx, spec: dict, rdir, source: str) -> dict:
    """run_release_step with both ends in the ledger. Raises JobError when its start cannot be witnessed: nothing ran."""
    app, env, rid, ident = spec["app"], spec["env"], spec["release"], {}

    def started(run_id, cname):              # durable before the container exists: who runs it, where
        boot = None
        with contextlib.suppress(OSError):
            boot = safefs.read_text(Path("/proc/sys/kernel/random/boot_id")).strip()
        ident.update(run=run_id, container=cname, source=source, pid=os.getpid(), boot=boot, since=p.iso())
        step_mark(p, ctx, app, env, rid, "started", **ident)

    def told():                              # Ctrl-C, `systemctl stop`: Compose hands it on, and whatever the command ends with now, it was stopped
        step_mark(p, ctx, app, env, rid, "started", **ident, told=True)

    def over(res):                           # durable before the container, the other witness, is removed
        step_mark(p, ctx, app, env, rid, res["outcome"], exit=res["exit"], seconds=res["seconds"], run=ident.get("run"),
                  **({"oom": True} if res.get("oom") else {}), **({"timed_out": True} if res.get("timed_out") else {}))
    return run_release_step(p, ctx, spec, rdir, on_start=started, on_told=told, on_end=over)


def run_on_live(p, ctx, app: str, env: str, rid: str, by: str) -> dict | None:
    """The release command of the release that serves, run again now because a person asked for it (its data was put back
    to a state from before it). A deploy of that release does nothing, so nothing else would. None: `rid` does not serve,
    and its deploy runs the command."""
    with p.locked(ctx):
        if (ctx.active(app, env) or {}).get("release") != rid:
            return None
        decision, why = step_decision(p, ctx, app, env, rid, ctx.history(app, env))
        if decision != "run":
            raise JobError(f"{app}/{env}: its release command is not run: {why}")
        spec = p.load_release(ctx, app, env, rid)
        out = tracked_step(p, ctx, spec, p.stage_release(ctx, spec), f"release-step by {by}")
    ctx.event("deploy.release_step_run" if out["ok"] else "deploy.release_step_failed", app=app, env=env, release=rid,
              exit=out["exit"], seconds=out["seconds"], by=by)
    return out


def run_release_step(p, ctx, spec: dict, rdir, runner=None, on_start=None, on_told=None, on_end=None) -> dict:
    """Run a release's step and wait for it: {"ok", "exit", "seconds", "output", "outcome"}. Never raises for the app's
    own failure; the deploy decides what a failure means. `on_start(run_id, container)` is called before the container
    exists, so the ledger names it; `on_told()` when pctl is told to stop meanwhile; `on_end(result)` once the outcome is
    known and BEFORE the container (the only other witness of it) is removed (0.20 removed it first, so a pctl killed in
    between left a run that nothing could settle).

    outcome: "done" (exit 0), "failed" (it ended on its own with another code), "interrupted" (stopped part way: its
    time limit, SIGKILL/SIGTERM, out of memory). 0.20 recorded an interrupted run as failed, so the next deploy ran a
    half-finished migration again; settle_from_container already held the same exits for a person."""
    rs = spec["meta"]["release_step"]
    runner = runner or p.run
    run_id = secrets.token_hex(4)
    project = spec["project"]
    # in the private staging directory, never in /run/paas/jobs, which the broker can write
    ov = p.stage_extra(ctx, rdir, f"{project}.release.{run_id}.json", {"services": {rs["service"]: {
        "healthcheck": {"disable": True}, "restart": "no", "logging": logshare.once(f"paas/{spec['app']}/{spec['env']}/{rs['service']}"),
        "labels": {"paas.job": "release", "paas.job.run": run_id}}}})
    cname = f"paas-release-{spec['app']}-{spec['env']}-{run_id}"
    base = p.compose_cmd(project, rdir, extra=[ov])
    # no --rm: the container (and its exit code) outlives a pctl that is killed; removed below once recorded
    cmd = [*base[:2], "--progress", "quiet", *base[2:], "run", "--no-deps", "-T",
           "--name", cname, rs["service"], *rs["command"]]
    if on_start:
        on_start(run_id, cname)
    t0 = time.monotonic()
    timed_out = False
    try:
        r = runner(cmd, check=False, timeout=int(rs["timeout"]))
        code, output = r.returncode, (r.stdout or "") + (("\n" + r.stderr) if r.stderr else "")
    except subprocess.TimeoutExpired as e:
        timed_out, code = True, 124
        output = ((e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or ""))
        output += f"\n(stopped after {rs['timeout']} s)"
        runner(["docker", "stop", "--time", "10", cname], check=False, timeout=60)
    except (KeyboardInterrupt, SystemExit):
        if on_told:
            on_told()
        raise
    finally:
        with contextlib.suppress(OSError):
            ov.unlink()
    seen = job_probe(cname, runner)
    if cut := cut_off(code, timed_out, seen):
        seen, timed_out, output = outlived(cname, runner, t0 + int(rs["timeout"]), output)
        code = 124 if timed_out else code
    if code != 0 and seen is None or seen and seen["state"] == "created" and seen["exit"] is None:      # the ledger says "started": the next try settles it
        raise JobError("the connection to Docker was cut off " + ("before its release command started: it is tried again" if seen else
                       "while its release command ran, and Docker does not say yet how that ended"))
    oom = bool(seen and seen.get("oom"))
    if seen and seen["state"] == "exited" and not timed_out:
        code = seen["exit"]                              # the container's own exit code, not Compose's
    outcome = "done" if code == 0 and not oom else (
        "interrupted" if timed_out or oom or code in INTERRUPTED_EXITS or cut and code == UNKNOWN_EXIT else "failed")
    res = {"ok": outcome == "done", "exit": code, "seconds": round(time.monotonic() - t0, 2), "outcome": outcome,
           "oom": oom, "timed_out": timed_out, "container": cname,
           "output": p.tail_text(p.redact(output), OUTPUT_TAIL)}
    if on_end:
        on_end(res)
    runner(["docker", "rm", "-f", "-v", cname], check=False, timeout=60)
    return res


def cut_off(code: int, timed_out: bool, seen: dict | None) -> bool:
    """`docker compose run` came back while its command goes on, or with an end that is not the command's own: its connection to Docker was cut
    off. A 0 is believed only of a container that has ended (`docker exec` says 0 when it is cut off: R14-331)."""
    if timed_out or seen is None:
        return code != 0 and not timed_out
    return seen["running"] or seen["state"] == "exited" and seen["exit"] != code


def outlived(cname: str, runner, end: float, output: str) -> tuple[dict | None, bool, str]:
    """(what Docker says of it at last, whether its time was up, what it had said), for a command that was cut off (above), whose container may
    go on. `docker compose run` ends with its connection, and that is cut off when Docker is started anew, whose containers run on (live-restore),
    or the Docker guard. Up to 0.26 the migration or the job was called failed then, and its container was removed in the middle of its work; the
    next deploy ran the migration again (R14-332). `end`: when its time is up (time.monotonic())."""
    heard = time.monotonic()
    while (seen := job_probe(cname, runner)) is None or seen["running"]:
        now = time.monotonic()
        if now >= end:
            runner(["docker", "stop", "--time", "10", cname], check=False, timeout=60)
            return job_probe(cname, runner), True, output
        if seen is None and now - heard > DOCKER_BACK:
            return None, False, output
        if seen is not None:
            with contextlib.suppress(subprocess.TimeoutExpired):
                runner(["docker", "wait", cname], check=False, timeout=end - now)
            heard = time.monotonic()
        time.sleep(1)
    if seen["state"] == "exited":                           # what it said after the cut is in its log
        r = runner(["docker", "logs", "--tail", "400", cname], check=False, timeout=60)
        if r.returncode == 0:
            output = (r.stdout or "") + (("\n" + r.stderr) if r.stderr else "")
    return seen, False, output


RUN_RE = re.compile(r"^[0-9a-f]{8}\Z")
RUN_NAME = re.compile(r"paas-(job|release)-[a-z0-9-]{1,140}")            # the container of a run


def note_retiring(p, ctx, app: str, env: str, c: dict) -> bool:
    """Teardown and GC are about to stop and remove a scheduled job's container: leave a note its runner reads when
    the run ends, so the run is recorded as interrupted by the retirement, not as a failure. The runner also
    sees a release that is no longer live; the note covers the rest (recreate strategy, destroy).
    Also for a container that is no longer running while its run is still open (the runner has not recorded it yet):
    once it is removed the runner finds no container, and without the note took that for "never made" and recorded
    "not_started", the one outcome that is tried again (0.24.0 gate round 1, jobs_e2e "retire" on Debian).

    True when the container may be removed: the note is on disk (written and synced), or the container needs none
    (not a scheduled job's, or its run is already recorded). False when a note was needed and could not be written,
    or whether one is needed could not be told: the caller keeps the container, whose exit code is then the runner's
    evidence (independent review of 0.24.0: a note lost to ENOSPC let a removed container look as if it had never
    been made, and the slot ran twice). Never raises."""
    try:
        labels = (c.get("Config") or {}).get("Labels") or {}
        run_id = str(labels.get("paas.job.run") or "")
        job = str(labels.get("paas.job") or "")
        if job in ("", "release") or not JOB_NAME_RE.match(job) or not RUN_RE.match(run_id):
            return True
        if not (c.get("State") or {}).get("Running") and \
                run_id not in {h.get("run") for h in open_runs(p, ctx, app, env, job)}:
            return True
        jd = _jdir(ctx, app, env)
        jd.mkdir(parents=True, exist_ok=True)
        p.write_atomic(jd / f".retiring-{run_id}", p.iso())
        return True
    except Exception as e:  # noqa: BLE001 - the note is not on disk: the container stays
        with contextlib.suppress(Exception):
            (getattr(p, "log", None) or (lambda *a, **k: None))(
                "warn", "a scheduled job's container was kept: the note that it is being retired could not be written",
                app=app, env=env, container=str(c.get("Name") or "").lstrip("/"),
                error=f"{type(e).__name__}: {str(e)[:200]}")
        with contextlib.suppress(Exception):
            if getattr(p, "once_per", None) is None or p.once_per(ctx, app, env, "job-evidence-kept", 3600):
                ctx.event("job.evidence_kept", app=app, env=env,
                          container=str(c.get("Name") or "").lstrip("/"), error=str(e)[:200])
        return False


def _retired_note(ctx, app: str, env: str, run_id: str) -> bool | None:
    """True: teardown or GC left the note (it is taken away now); False: there is none; None: whether there is one
    cannot be told (the directory cannot be read), which the caller takes as uncertain, never as "no note"."""
    f = _jdir(ctx, app, env) / f".retiring-{run_id}"
    try:
        os.lstat(f)
    except FileNotFoundError:
        return False
    except OSError:
        return None
    with contextlib.suppress(OSError):
        f.unlink()               # left behind, a note names a run id that is never used again: harmless
    return True


def settle_before_removal(p, ctx, app: str, env: str, rid: str, c: dict) -> bool:
    """Teardown and garbage collection are about to remove a release command's container. If the ledger's
    newest entry for that release is a "started" run in this container, its outcome is written first: from the exit
    code, or as interrupted (stopped by the removal itself) when it is still running. Never raises.

    True when the container may go: its outcome is in the ledger, or it holds nothing the ledger needs. False when
    the outcome could not be written (or the ledger could not be read): the container is the only evidence left of
    what the command did, so the caller keeps it (P0 evidence review; 0.23 swallowed the failure and removed it, and
    the run's exit code went with it). The next teardown or GC tries again."""
    try:
        return _settle_before_removal(p, ctx, app, env, rid, c)
    except Exception as e:  # noqa: BLE001 - the evidence is not safe: keep the container
        log = getattr(p, "log", None) or (lambda *a, **k: None)
        with contextlib.suppress(Exception):
            log("warn", "release-command container kept: its outcome could not be written to the ledger",
                app=app, env=env, release=str(rid)[:12], container=str(c.get("Name") or "").lstrip("/"),
                error=f"{type(e).__name__}: {str(e)[:200]}")
        with contextlib.suppress(Exception):
            if getattr(p, "once_per", None) is None or p.once_per(ctx, app, env, f"evidence-kept:{rid}", 3600):
                ctx.event("release_step.evidence_kept", app=app, env=env, release=rid,
                          container=str(c.get("Name") or "").lstrip("/"), error=str(e)[:200])
        return False


def _settle_before_removal(p, ctx, app: str, env: str, rid: str, c: dict) -> bool:
    if True:
        st = step_state(p, ctx, app, env, rid)
        name = str(c.get("Name") or "").lstrip("/")
        if not st or st.get("phase") != "started" or st.get("container") != name:
            try:
                last = witness_summary(ctx, app, env, rid)["last"]      # the file lost it: the witnesses' start
            except WitnessUnreadable:
                if st and st.get("phase") not in (None, "started") and st.get("container") == name:
                    return True               # the ledger has this container's own outcome: nothing to lose
                # No entry of its own in the ledger and the witnesses cannot be read: whether this container holds
                # the only record of a run cannot be told, so it stays (independent review of 0.24.0: it was
                # removed). The caller logs it, raises release_step.evidence_kept, and tries again later
                raise
            if not last or last.get("phase") != "started" or last.get("container") != name:
                return True
            st = {k: v for k, v in last.items() if k != "source"}
        state = c.get("State") or {}
        if state.get("Running"):
            step_mark(p, ctx, app, env, rid, "interrupted", settled="its release was retired while it ran",
                      run=st.get("run"))
            return True
        phase, more = ended(st, state_of(state))
        step_mark(p, ctx, app, env, rid, phase, run=st.get("run"), **more)
        return True


# -------------------------------------------------------------------------------------------------- run
def _job_override(spec: dict, job: str, j: dict, run_id: str) -> dict:
    """What a job's container changes from its service: no health check (a job is not a server, and an unhealthy
    container would draw the watchdog), never restarted, labelled as a job so the watchdog and drift leave it alone."""
    return {"services": {j["service"]: {"healthcheck": {"disable": True}, "restart": "no",
                                        "logging": logshare.once(f"paas/{spec['app']}/{spec['env']}/{j['service']}"),
                                        "labels": {"paas.job": job, "paas.job.run": run_id}}}}


def at_large(p, ctx, app: str, env: str, job: str, runner) -> list[tuple[str, str]] | None:
    """(name, release) of every container of this job that runs, asked of Docker itself: a run no record here knows (its records were lost with the
    disk, or are from before a restore) goes on all the same. None when Docker does not answer."""
    try:
        r = runner(["docker", "ps", "--no-trunc", "--filter", f"label=paas.app={app}", "--filter", f"label=paas.env={env}", "--filter", f"label=paas.job={job}",
                    "--format", '{{.Names}}\t{{.Label "paas.release"}}'], check=False, timeout=30)
    except Exception:  # noqa: BLE001 - no answer: None, and the caller says so
        return None
    if r.returncode != 0:
        return None
    rows = [(x.split("\t") + [""])[:2] for x in (r.stdout or "").splitlines()]
    return [(name, rid) for name, rid in rows if RUN_NAME.fullmatch(name) and jobstate.RUN_RE.fullmatch(name[-8:])]


UNSAID_FOR = 300                 # seconds of silence about a run before the doctor names it
UNSAID = "Docker does not say whether {} has ended: no run is started beside it"


def still_going(p, ctx, app: str, env: str, job: str, lock, runner) -> tuple[str | None, bool]:
    """(why no run of this job may start now, whether that is known), with (None, True): it may, and the job's lock is taken. The last one is
    still going: its pctl holds the lock; and when that was killed, its container works on without it. Up to 0.26 the next run started
    beside it (R14-335), and up to 0.27 when Docker did not answer the question (J-03), or after 200 skipped slots, when its start was no longer among
    the records that were read (J-02 of the review of 0.27.0)."""
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return "the previous run is still going", True
    with _keeping(p, ctx, app, env, job, look=True):
        pass                                              # what an older release wrote in the meantime counts
    for last in (False, True):                          # one that ends between two questions is settled by the second
        _settle(p, ctx, app, env, job, runner)
        if not (left := open_runs(p, ctx, app, env, job)):
            break
        name = str(left[0].get("container") or f"run {left[0]['run']}")
        if (seen := job_probe(name, runner)) and seen["running"]:
            return f"the previous run is still going in {name}, though the pctl that started it is gone", True
        if last or seen is None:
            return UNSAID.format(name), False
    found = at_large(p, ctx, app, env, job, runner)
    if found is None:
        return UNSAID.format("a run of this job"), False
    for name, rid in found:          # from now on it is known: it is waited for, has its time, and its end is recorded
        _record(p, ctx, app, env, job, {"result": "started", "run": name[-8:], "slot": None, "trigger": "found at work", "release": rid,
                                        "container": name, "adopted": True})
    return (f"a run nobody here knew of is still going in {found[0][0]}", True) if found else (None, True)


def ran_before(p, ctx, app: str, env: str, job: str, slot: int) -> dict | None:
    """What is known of a slot that may not run again, None for one that may. A slot runs at most once (P0 jobs review): a second `jobs exec
    --slot` for it (a tick that crashed after launching and launched again, a unit started twice, a clock that went back) is refused
    when a run was ever started for it. Only one that never started (retry_safe) may be tried again."""
    st = kept_state(p, ctx, app, env, job)
    if not jobstate.used(st, slot):
        return None
    slot_iso = p.iso(slot * 60)
    prior = [h for h in history(p, ctx, app, env, job, 1000) if h.get("slot") == slot_iso and h.get("result") in jobstate.RUNS]
    if prior:
        return prior[-1]
    why = "it lies in a time this server has no records of" if slot <= st["floor"] else "its record is no longer in the history"
    return {"run": None, "result": why}


def execute(p, ctx, app: str, env: str, job: str, *, slot: int | None = None, trigger: str = "manual",
            runner=None) -> dict:
    """Run one job now on the live release, wait for it, record the result. One run of a job at a time."""
    p.validate_target(app, env)
    if not JOB_NAME_RE.match(job or ""):
        raise JobError(f"invalid job name {job!r}")
    spec, jobs = live_jobs(p, ctx, app, env)
    if not spec:
        raise JobError(f"{app}/{env}: nothing live (or a preview: previews never run jobs)")
    j = jobs.get(job)
    if not j:
        raise JobError(f"{app}/{env}: no job {job!r} in the live release" +
                       (f" (it has: {', '.join(sorted(jobs))})" if jobs else ""))
    runner = runner or p.run
    jd = _jdir(ctx, app, env)
    slot_iso = p.iso(slot * 60) if slot is not None else None
    lock = os.fdopen(p.open_lock(jd / f".{job}.lock"), "r+b")      # no link, no FIFO
    try:
        going, sure = still_going(p, ctx, app, env, job, lock, runner)
        if slot is not None and (last := ran_before(p, ctx, app, env, job, slot)):
            rec = _record(p, ctx, app, env, job, {
                "result": "skipped", "slot": slot_iso, "trigger": trigger, "release": spec["release"],
                "why": f"this slot already ran (run {last['run']}: {last.get('result')}); a slot runs once" if last.get("run") else
                       f"this slot ran, or may have: {last['result']}; a slot runs once"})
            if p.once_per(ctx, app, env, f"job-dup:{job}:{slot_iso}", 86400):
                ctx.event("job.duplicate_refused", app=app, env=env, job=job, slot=slot_iso, run=last.get("run"))
            return rec
        if going and not sure and slot is not None:         # nothing was made for this slot: it is tried again, like one whose image is not here
            return never_started(p, ctx, app, env, job, slot, trigger, spec["release"], going)
        if going:
            rec = _record(p, ctx, app, env, job, {"result": "skipped", "why": going, "slot": slot_iso, "trigger": trigger, "release": spec["release"]})
            if p.once_per(ctx, app, env, f"job-skip:{job}", 3600):
                ctx.event("job.skipped", app=app, env=env, job=job, why="previous run still going" if sure else going)
            return rec
        run_id = secrets.token_hex(4)
        try:
            full = p.load_release(ctx, app, env, spec["release"])    # checked against current policy
            if full["violations"]:
                raise JobError(f"{app}/{env}: the live release is refused by current policy: " +
                               "; ".join(full["violations"][:3]))
            project = full["project"]
            p.materialize_secrets(ctx, full)         # the override names its secret files: render from what is decrypted
            j = (full["meta"].get("jobs") or {}).get(job)          # the checked release's own definition, never another
            if not j:
                raise JobError(f"{app}/{env}: no job {job!r} in the live release")
            rdir = p.stage_release(ctx, full)
            # in the private staging directory, never in /run/paas/jobs, which the broker can write
            ov = p.stage_extra(ctx, rdir, f"{project}.{job}.{run_id}.json", _job_override(spec, job, j, run_id))
        except Exception as e:  # noqa: BLE001 - nothing was made yet: the slot is on record, and is tried again
            if slot is not None:
                never_started(p, ctx, app, env, job, slot, trigger, spec["release"], f"it could not be prepared: {e}")
            raise
        cname = f"paas-job-{app}-{env}-{job}-{run_id}"
        base = p.compose_cmd(project, rdir, extra=[ov])
        # no --rm (P0 jobs review): the container and its exit code outlive a pctl that is killed, so the next tick
        # settles the run from them (settle_runs); 0.23 used --rm and such a run left no trace at all
        cmd = [*base[:2], "--progress", "quiet", *base[2:], "run", "--no-deps", "-T",
               "--name", cname, j["service"], *j["command"]]          # quiet: only the job's own output is recorded
        image = str((((full.get("compose") or {}).get("services") or {}).get(j["service"]) or {}).get("image") or "")
        if image and runner(["docker", "image", "inspect", image], check=False, timeout=60).returncode != 0:
            # Compose is not run at all: nothing can have started, which is the affirmative evidence "not_started"
            # needs. An image that is not on the host is the usual way a run never starts
            with contextlib.suppress(OSError):
                ov.unlink()
            rec = _record(p, ctx, app, env, job, {
                "result": "not_started", "run": run_id, "slot": slot_iso, "trigger": trigger,
                "release": spec["release"], "retry_safe": True,
                "why": f"its image ({image[:120]}) is not on this host (or Docker did not answer): Compose was not run, "
                       "nothing ran (safe to try again)"})
            ctx.event("job.failed", app=app, env=env, job=job, exit=None, seconds=0, release=spec["release"],
                      timed_out=False, trigger=trigger, error="image not on this host", retry_safe=True)
            return rec
        try:                  # the execution identity is on disk before anything runs; without it nothing runs
            _record(p, ctx, app, env, job, {"result": "started", "run": run_id, "slot": slot_iso, "trigger": trigger,
                                            "release": spec["release"], "container": cname})
        except Exception as e:  # noqa: BLE001
            with contextlib.suppress(OSError):
                ov.unlink()
            raise JobError(f"{app}/{env}/{job}: the run's start cannot be recorded ({e}): it is not run") from e
        t0 = time.monotonic()
        timed_out = False
        try:
            r = runner(cmd, check=False, timeout=int(j["timeout"]))
            code, output = r.returncode, (r.stdout or "") + (("\n" + r.stderr) if r.stderr else "")
        except subprocess.TimeoutExpired as e:
            timed_out, code = True, 124
            output = ((e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or ""))
            runner(["docker", "stop", "--time", "10", cname], check=False, timeout=60)
        finally:
            with contextlib.suppress(OSError):
                ov.unlink()
        seen = job_probe(cname, runner)
        if cut_off(code, timed_out, seen):
            seen, timed_out, output = outlived(cname, runner, t0 + int(j["timeout"]), output)
            code = 124 if timed_out else code
        secs = round(time.monotonic() - t0, 2)
        if seen is None and (code != 0 or timed_out):
            # Docker did not answer: whether the command ran, and how it ended, is not known here. The run stays
            # "started" and the next tick settles it from the container (settle_runs); never retry_safe on a guess
            rec = {"result": "started", "run": run_id, "slot": slot_iso, "trigger": trigger,
                   "release": spec["release"], "container": cname, "unsettled": True,
                   "why": "Docker did not answer after the run; its outcome is settled from the container later"}
            ctx.event("job.unsettled", app=app, env=env, job=job, run=run_id, slot=slot_iso, release=spec["release"])
            return rec
        state = (seen or {}).get("state")
        oom = bool(seen and seen.get("oom"))
        if state == "exited" and not timed_out:
            code = seen["exit"]                              # the container's own exit code, not Compose's
        noted = _retired_note(ctx, app, env, run_id)      # teardown or GC removed (or is removing) its container
        # Nothing ran only when Docker shows the container made and never started (Compose failed in between). A
        # container that is gone is not evidence that nothing ran: teardown or GC may have removed it (the
        # note says so, unless it could not be written), or someone outside the platform did. Its outcome is then
        # unknown unless the note says it was retired: "uncertain", never tried again by the platform
        not_started = state == "created"
        vanished = state == "gone" and not timed_out and not noted and (code != 0 or noted is None)
        result = "not_started" if not_started else "uncertain" if vanished else (
            "ok" if code == 0 and not oom else "timeout" if timed_out else "failed")
        retired = None
        if result == "failed" and (code in INTERRUPTED_EXITS or (state == "gone" and noted)):
            # stopped from outside (SIGTERM, SIGKILL): a deploy or GC retired the release it ran on while it ran.
            # 0.21.0 recorded that as an ordinary failure and raised job.failed, which blames the job; the run is
            # recorded as interrupted instead, and nothing re-runs it: what it had done is not known
            act = ctx.active(app, env)
            if noted or not act or act.get("release") != spec["release"]:
                result, retired = "interrupted", (act or {}).get("release")
        rec = _record(p, ctx, app, env, job, {
            "result": result, "exit": code, "seconds": secs, "slot": slot_iso, "trigger": trigger,
            "release": spec["release"], "run": run_id, "output": p.tail_text(p.redact(output), OUTPUT_TAIL),
            "retry_safe": result == "not_started", **({"oom": True} if oom else {}),
            **({"why": "its release was retired while it ran (a deploy or GC stopped it); not run again",
                "now_live": retired} if result == "interrupted" else {}),
            **({"why": "its container is gone and nothing records why (it was removed outside the platform, or the note "
                       "of its retirement was lost): whether its command ran cannot be told. Not run again by the "
                       "platform; check what it does, then run it by hand if it should"}
               if result == "uncertain" else {}),
            **({"why": "its container was made and never started: the command never ran (safe to try again)"}
               if result == "not_started" else {})})
        runner(["docker", "rm", "-f", "-v", cname], check=False, timeout=60)   # recorded: the container may go
        if result == "uncertain":
            ctx.event("job.uncertain", app=app, env=env, job=job, run=run_id, slot=slot_iso, release=spec["release"])
        elif result == "interrupted":
            ctx.event("job.interrupted", app=app, env=env, job=job, exit=code, seconds=secs, release=spec["release"],
                      now_live=retired, trigger=trigger)
        elif result != "ok":
            ctx.event("job.failed", app=app, env=env, job=job, exit=code, seconds=secs, release=spec["release"],
                      timed_out=timed_out, trigger=trigger, error=p.tail_text(p.redact(output), 300),
                      retry_safe=result == "not_started")
        return rec
    finally:
        lock.close()


# What a run record's result means (P0 jobs review):
#   started      the execution identity, written before the container exists (run id, slot, container name)
#   ok / failed / timeout / interrupted   it ran; failed means it ran and exited non-zero: its side effects may have
#                happened, so it is never retried by the platform
#   not_started  Compose failed before any container existed: nothing ran, safe to try again (retry_safe)
#   uncertain    started, and then nothing can tell how it ended (pctl and its container are both gone)
#   skipped / missed / retrying   bookkeeping, not runs
# Which of them close a run, use a slot or leave it free is jobstate.py's.
FINAL, RETRY_MAX = jobstate.FINAL, jobstate.RETRY_MAX


def job_probe(cname: str, runner) -> dict | None:
    """Docker's view of the container of a job or a release command: {"state": "gone"} (no such container), {"state": "created"} (made, never
    started: its command never ran), {"state": "running"}, or {"state": "exited", "exit", "oom"}; each with
    "running", "exit" and "oom" too. None when Docker did not answer: unknown, which is not "gone" (found by
    tools/model/jobs_model.py: a daemon that stopped answering after a run made a run that had exited 3 look as if
    no container was ever made, so it was recorded retry_safe and run again)."""
    if not RUN_NAME.fullmatch(cname or ""):
        return None
    try:
        r = runner(["docker", "inspect", "-f", "{{json .State}}", cname], check=False, timeout=30)
    except Exception:  # noqa: BLE001 - an unanswered inspect is unknown: None, and the caller says so
        return None
    if getattr(r, "returncode", 1) != 0:
        err = f"{getattr(r, 'stderr', '') or ''} {getattr(r, 'stdout', '') or ''}".lower()
        if "no such object" in err or "no such container" in err:
            return {"state": "gone", "running": False, "exit": None, "oom": False}
        return None
    with contextlib.suppress(ValueError, TypeError, AttributeError):
        return state_of(json.loads(r.stdout))
    return None


def state_of(st: dict) -> dict:
    """Docker's own record of a container's state, in job_probe's words. One that was made and never started has the exit code 0 in it, or the
    code of the start that failed (127: no such program in the image)."""
    running, code = bool(st.get("Running")), int(st.get("ExitCode", -1))
    if str(st.get("Status") or "").lower() == "created" or not running and str(st.get("StartedAt") or "").startswith("0001-01-01"):
        return {"state": "created", "running": False, "exit": code if code > 0 else None, "oom": False}
    return {"state": "running" if running else "exited", "running": running, "exit": code, "oom": bool(st.get("OOMKilled"))}


def open_runs(p, ctx, app: str, env: str, job: str) -> list[dict]:
    """The starts of runs whose end is not proven, oldest first."""
    return sorted(kept_state(p, ctx, app, env, job)["open"].values(), key=lambda r: str(r.get("ts")))


def settle_runs(p, ctx, app: str, env: str, job: str, runner=None) -> list[dict]:
    """Runs whose pctl died (SIGKILL, a crash, the host going down) are given their outcome: from the container's
    exit code when it is still there, "uncertain" when it is not. Never while a run of the job is going (its lock is
    held for the whole run). A container that still runs is left alone until it ends, or its time is over: nobody else
    keeps that (R14-335). Returns the records written."""
    runner = runner or p.run
    if not open_runs(p, ctx, app, env, job):
        return []
    jd = _jdir(ctx, app, env)
    lock = os.fdopen(p.open_lock(jd / f".{job}.lock"), "r+b")
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return []                                   # a run is going: it records its own outcome
        return _settle(p, ctx, app, env, job, runner)
    finally:
        lock.close()


def _settle(p, ctx, app: str, env: str, job: str, runner) -> list[dict]:
    """settle_runs, for whoever holds the job's lock."""
    out = []
    for st in open_runs(p, ctx, app, env, job):
        cname, over = str(st.get("container") or ""), False
        if any(h.get("run") == st["run"] and h.get("result") in FINAL for h in history(p, ctx, app, env, job, 1000)):
            with _keeping(p, ctx, app, env, job, look=True):    # its end is on record, only not in the state: the disk was full, or an
                pass                                            # older release wrote it
            runner(["docker", "rm", "-f", "-v", cname], check=False, timeout=60)
            continue
        seen = job_probe(cname, runner)
        if bool(st.get("unknown")) != (seen is None):           # since when Docker does not say: once, not every minute
            with _keeping(p, ctx, app, env, job) as kept:
                if st["run"] in kept["open"]:
                    kept["open"][st["run"]]["unknown"] = p.iso() if seen is None else None
        if seen and seen["running"] and time_left(p, ctx, app, env, st, job) <= 0:
            runner(["docker", "stop", "--time", "10", cname], check=False, timeout=60)
            seen, over = job_probe(cname, runner), True
        base = {k: st.get(k) for k in ("run", "slot", "trigger", "release", "container")}
        if seen is None or seen["running"]:
            continue                 # Docker did not answer, or it runs on: settled when it can be told
        if seen["state"] == "created":
            rec = _record(p, ctx, app, env, job, {**base, "result": "not_started", "retry_safe": True,
                                                  "why": f"{NEVER_RAN} (safe to try again)"})
            runner(["docker", "rm", "-f", "-v", cname], check=False, timeout=60)
        elif seen["state"] == "exited":
            code, oom = 124 if over else seen["exit"], seen["oom"]
            result = "timeout" if over else "ok" if code == 0 and not oom else (
                "interrupted" if oom or code in (*INTERRUPTED_EXITS, UNKNOWN_EXIT) else "failed")
            rec = _record(p, ctx, app, env, job, {**base, "result": result, "exit": code, "oom": oom, "retry_safe": False,
                                                  "settled": ("stopped, its time was over" if over else "from the container's exit code") +
                                                             " (its pctl was gone)"})
            runner(["docker", "rm", "-f", "-v", cname], check=False, timeout=60)
            if result != "ok":
                ctx.event("job.interrupted" if result == "interrupted" else "job.failed", app=app, env=env, job=job, exit=code,
                          release=st.get("release"), trigger=st.get("trigger"), settled=True, **({"timed_out": True} if over else {}))
        else:
            rec = _record(p, ctx, app, env, job, {
                **base, "result": "uncertain", "retry_safe": False,
                "why": "it started, then its pctl and its container were both gone: whether it ran, and how far, "
                       "cannot be told. Not run again by the platform; check what it does, then run it by hand "
                       "if it should"})
            ctx.event("job.uncertain", app=app, env=env, job=job, run=st.get("run"), slot=st.get("slot"),
                      release=st.get("release"))
        out.append(rec)
    return out


def retry_slot(p, ctx, app: str, env: str, job: str, minute: int) -> int | None:
    """The newest slot that may be tried again (jobstate.retry): every run of it never started."""
    return jobstate.retry(kept_state(p, ctx, app, env, job), minute)


def resolve_run(p, ctx, app: str, env: str, job: str, run: str, by: str, runner=None) -> dict:
    """A person says that a run is over, of which Docker does not: only that lets the job's next run start. What Docker does say is
    believed before the person."""
    runner = runner or p.run
    if not JOB_NAME_RE.match(job or ""):
        raise JobError(f"invalid job name {job!r}")
    mine = {r["run"]: r for r in open_runs(p, ctx, app, env, job)}
    if run not in mine:
        raise JobError(f"{app}/{env}/{job} has no open run {run!r}" + (f": open is {', '.join(mine)}" if mine else ": none is open"))
    lock = os.fdopen(p.open_lock(_jdir(ctx, app, env) / f".{job}.lock"), "r+b")
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise JobError(f"the pctl that started a run of {app}/{env}/{job} is still at work: it records how it ends") from None
        done = {r.get("run"): r for r in _settle(p, ctx, app, env, job, runner)}
        if run in done:
            return done[run]
        st, cname = mine[run], str(mine[run].get("container") or "")
        if (seen := job_probe(cname, runner)) and seen["running"]:
            raise JobError(f"{cname} still runs: wait for its end, or stop it (docker stop {cname}); the next tick records how it ended")
        rec = _record(p, ctx, app, env, job, {**{k: st.get(k) for k in ("run", "slot", "trigger", "release", "container")},
                                              "result": "uncertain", "retry_safe": False, "resolved": by,
                                              "why": f"{by} said that it is over; Docker did not say how it ended"})
        ctx.event("job.resolved", app=app, env=env, job=job, run=run, by=by)
        return rec
    finally:
        lock.close()


# ---------------------------------------------------------------------------------------------- reading
def status(p, ctx, app: str | None = None, now: float | None = None) -> list[dict]:
    """Every job of every live environment: schedule, next run, the last result, and the counts of recent runs."""
    now = p.now() if now is None else now
    minute = int(now // 60)
    out = []
    for a, env in p.all_active(ctx):
        if app and a != app:
            continue
        spec, jobs = live_jobs(p, ctx, a, env)
        for name, j in sorted(jobs.items()):
            hist = history(p, ctx, a, env, name, 50)
            runs = [h for h in hist if h.get("result") in FINAL]
            last = runs[-1] if runs else None
            open_ = open_runs(p, ctx, a, env, name)
            try:
                nxt = next_slot(Cron(j["schedule"]), minute, _tz(j.get("timezone")))
            except JobError:
                nxt = None
            out.append({"app": a, "env": env, "job": name, "schedule": j["schedule"], "timezone": j.get("timezone"),
                        "command": j["command"], "service": j["service"], "timeout": j["timeout"],
                        "catch_up": j.get("catch_up", False), "release": spec["release"],
                        "next_run": p.iso(nxt * 60) if nxt is not None else None,
                        "last": ({k: last.get(k) for k in ("ts", "result", "exit", "seconds", "trigger", "release", "why")}
                                 if last else None),
                        "open": [{k: r.get(k) for k in ("run", "ts", "slot", "container", "unknown")} for r in open_],
                        "recent": {"ok": sum(h["result"] == "ok" for h in runs),
                                   "failed": sum(h["result"] in ("failed", "timeout") for h in runs),
                                   "interrupted": sum(h["result"] == "interrupted" for h in runs),
                                   "uncertain": sum(h["result"] == "uncertain" for h in runs),
                                   "not_started": sum(h["result"] == "not_started" for h in runs),
                                   "skipped": sum(h.get("result") == "skipped" for h in hist),
                                   "missed": sum(int(h.get("slots") or 0) for h in hist if h.get("result") == "missed")}})
    return out


def findings(p, ctx, now: float | None = None) -> list[dict]:
    """Doctor: a job whose last run failed or timed out, and jobs that missed slots in the last day."""
    now = p.now() if now is None else now
    out = []
    for r in status(p, ctx, now=now):
        key, name = f"{r['app']}/{r['env']}", r["job"]
        last = r["last"]
        cmd = f"pctl jobs history {r['app']} {r['env']} {name}"
        for run in (o for o in r["open"] if o["unknown"] and now - p.parse_iso(o["unknown"]) >= UNSAID_FOR):
            out.append(issues.finding(
                "high", f"{key}: whether a run of scheduled job {name} has ended cannot be told",
                [f"run {run['run']} started {run['ts']}; Docker has not said since {run['unknown']} whether {run['container']} still works",
                 "no run is started beside it, so the job does not run meanwhile; it goes on by itself when Docker answers"],
                [{"text": "Docker hangs, or cannot say anything about this one container", "confidence": "medium"}],
                [issues.act(f"docker inspect {run['container']}", "safe", "does Docker answer?"),
                 issues.act(f"sudo pctl jobs resolve {r['app']} {r['env']} {name} {run['run']}", "changes-state",
                            "only when you know that it is over: the next run may start then")], subject=key))
        if last and last["result"] == "uncertain":
            out.append(issues.finding(
                "high", f"{key}: scheduled job {name} ended in an unknown state",
                [f"run started {last['ts']}: its pctl and its container were both gone afterwards",
                 "whether it ran, and how far, cannot be told; the platform does not run it again"],
                [{"text": "The host stopped, or pctl was killed, while the job ran", "confidence": "medium"}],
                [issues.act(cmd, "safe", "what was recorded"),
                 issues.act(f"sudo pctl jobs run {r['app']} {r['env']} {name}", "changes-state",
                           "run it again by hand once you know it is safe")], subject=key))
        if last and last["result"] in ("interrupted", "not_started"):
            began = last["result"] == "interrupted"
            out.append(issues.finding(
                "medium", f"{key}: scheduled job {name} " + ("was stopped part way" if began else "could not be started"),
                [f"last run {last['ts']}: {str(last.get('why') or 'stopped from outside')[:240]}",
                 "it may have done part of its work; it is not run again by itself before its next time" if began else
                 "its command never ran",
                 f"next run {r['next_run'] or 'not scheduled'}"], [],
                [issues.act(cmd, "safe", "what was recorded"),
                 issues.act(f"sudo pctl jobs run {r['app']} {r['env']} {name}", "changes-state", "run it now")], subject=key))
        if last and last["result"] in ("failed", "timeout"):
            out.append(issues.finding(
                "medium", f"{key}: scheduled job {name} failed",
                [f"last run {last['ts']}: " + (f"stopped after its timeout ({r['timeout']} s)" if last["result"] == "timeout"
                                                else f"exit {last.get('exit')} after {last.get('seconds')} s"),
                 f"{r['recent']['failed']} of the last {r['recent']['ok'] + r['recent']['failed']} runs failed",
                 f"next run {r['next_run'] or 'not scheduled'}"],
                [{"text": "The job's code, its data or a service it needs; its output says which", "confidence": "medium"}],
                [issues.act(cmd, "safe", "its output and exit code"),
                 issues.act(f"sudo pctl jobs run {r['app']} {r['env']} {name}", "changes-state", "run it again now")],
                subject=key))
        recent_missed = [h for h in history(p, ctx, r["app"], r["env"], name, 50)
                         if h.get("result") == "missed" and now - p.parse_iso(h["ts"]) < 86400]
        if recent_missed:
            n = sum(int(h.get("slots") or 0) for h in recent_missed)
            out.append(issues.finding(
                "low", f"{key}: scheduled job {name} missed {n} run{'s' if n != 1 else ''}",
                [f"the server or its timer was down when they were due (last record {recent_missed[-1]['ts']})",
                 "catch_up = true runs the newest missed slot once" if not r.get("catch_up") else "catch_up is on"],
                actions=[issues.act(cmd), issues.act("systemctl status paas-jobs.timer")], subject=key))
    state = p.read_json(ctx.state / "jobs" / "tick.json", {}) or {}
    out += clockmod.finding(p, state)
    clock = state.get("clock")
    if isinstance(clock, dict) and clock.get("ts") and now - p.parse_iso(clock["ts"]) < 7 * 86400:
        out.append(issues.finding(
            "medium", "The server's clock was ahead and was put back", [
                f"by {clock.get('minutes')} minutes, noticed {clock['ts']}: scheduled jobs go on from the right time",
                "a job whose time fell into the wrong stretch may have run early; it does not run twice for the same slot",
                "certificates, sign-in codes and backups' dates depend on the clock too",
                "point-in-time recovery reaches a moment after the correction from a base backup made after it: the nightly backup "
                "takes one, `pctl service pitr NAME base` takes one now"],
            actions=[issues.act("timedatectl timesync-status"), issues.act("systemctl status systemd-timesyncd")], subject="clock"))
    return out


def human(rows: list[dict]) -> str:
    if not rows:
        return "no scheduled jobs in any live release ([jobs.NAME] in paas.toml, docs/jobs.md)"
    lines = []
    for r in rows:
        last = r["last"]
        lines.append(f"{r['app']}/{r['env']}/{r['job']}  {r['schedule']} ({r['timezone']})  next {r['next_run'] or '-'}  "
                     + (f"last {last['result']} {last.get('seconds')} s at {last['ts']}" if last else "never ran")
                     + (f"  [{r['recent']['failed']} failed, {r['recent']['missed']} missed recently]"
                        if r["recent"]["failed"] or r["recent"]["missed"] else ""))
    return "\n".join(lines)
