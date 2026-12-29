"""What Bridge, the API and the doctor read, remembered for a few seconds and the same for all of them."""
from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import re
import shutil
import signal
import threading
from pathlib import Path

import clock
import envstate
import safefs


def fault(pctl, point: str) -> None:
    """Fault injection for crash-consistency tests: PAAS_FAULT=<point> SIGKILLs pctl right there."""
    if os.environ.get("PAAS_FAULT") == point:
        pctl.log("warn", "fault injection", point=point)
        os.kill(os.getpid(), signal.SIGKILL)


def step(ctx, stage: str, detail: str = "") -> None:
    if ctx.progress:
        ctx.progress(stage, detail)


_REFRESHING: set = set()


_REFRESH_LOCK = threading.Lock()


RELEASE = Path(os.path.realpath(__file__)).parent.parent.name          # the directory of the release that runs (host/releases.sh)


def cache_file(ctx, key: str) -> Path:
    """Where the answer to KEY is remembered: each release has its own. Up to 0.26 the doctor and Bridge could show, for up to
    ten minutes after an upgrade, what the release before it had found, by that one's rules and in its words."""
    return ctx.run / "cache" / f"{key}-{RELEASE}.json"


def cached(pctl, ctx, key: str, ttl: float, fn, stale: float = 0):
    """Small JSON cache on tmpfs so polling UIs cannot turn diagnostics into CPU load.
    stale > 0 (long-lived callers such as the Bridge broker): an entry older than ttl but younger than ttl + stale
    is answered at once while one background thread computes the next, so no request waits for a slow probe."""
    path = cache_file(ctx, key)
    age, data = None, None
    with contextlib.suppress(OSError, ValueError, RecursionError):
        age = pctl.now() - path.stat().st_mtime
        if -clock.SKEW <= age < ttl + stale:
            data = safefs.load_json(path)           # the run tree: no FIFO, no device
    if data is not None and age < ttl:
        return data
    if data is not None:
        with _REFRESH_LOCK:
            start = key not in _REFRESHING
            _REFRESHING.add(key)
        if start:
            def refresh():
                try:
                    with contextlib.suppress(Exception):
                        fresh = fn()
                        with contextlib.suppress(OSError):
                            pctl.write_atomic(path, json.dumps(fresh, default=str))
                finally:
                    with _REFRESH_LOCK:
                        _REFRESHING.discard(key)
            threading.Thread(target=refresh, name=f"cache-{key}", daemon=True).start()
        return data
    data = fn()
    with contextlib.suppress(OSError):
        pctl.write_atomic(path, json.dumps(data, default=str))
    return data


def audit_cached(pctl, ctx, ttl: float) -> dict:
    """The security audit reads the firewall. A process that cannot (the Bridge broker) reads the last result of
    a privileged run (metrics timer every 10 minutes, hourly audit timer, CLI) and never caches its own."""
    if pctl.can_read_firewall():
        return pctl.cached(ctx, "audit", ttl, lambda: pctl.audit(ctx, emit=False))
    return pctl.cached_only(ctx, "audit", max(ttl, 7200)) or {"findings": [], "pending": True}


def drift_cached(pctl, ctx, ttl: float) -> dict:
    """Drift renders each compose file as 'nobody'. A process that cannot drop privileges (the hardened Bridge
    broker) only reads what a privileged run left (the metrics timer refreshes it every 5 minutes) and never
    computes or caches drift itself: its render would fail, and a cached failure reads as drift everywhere. Since
    A-BROKER-UID step 3b the broker is not root, which can_drop_privileges reads as "nothing to drop": in_broker()
    keeps it a reader (each render would be a transient unit of PID 1's, per request)."""
    if pctl.can_drop_privileges() and not pctl.in_broker():
        return _still(ctx, pctl.cached(ctx, "drift", ttl, lambda: pctl.drift(ctx)))
    return drift_read(pctl, ctx, max(ttl, 900))


def drift_read(pctl, ctx, max_age: float) -> dict:
    """The last reading, for who may not compute one or must not wait for it."""
    got = pctl.cached_only(ctx, "drift", max_age)
    return _still(ctx, got) if got else {"issues": [], "pending": True}


def _still(ctx, got: dict) -> dict:
    """Without what the reading says of an environment that was deployed, rolled back or removed after it began: of an app that
    had been serving for a minute the doctor said "desired but not deployed", with a step to take. The next reading knows."""
    at = clock.epoch(got.get("ts"))

    def holds(key: str, issue: str = "") -> bool:
        if at is None or key.count("/") != 1:
            return True
        try:
            return (ctx.env_dir(*key.split("/")) / "active.json").stat().st_mtime < at
        except OSError:                                                            # nothing is deployed there now
            return "running" not in issue
    issues = [i for i in got["issues"] if holds(i.split(":")[0], i)]
    return {**got, "issues": issues, "waiting": {k: w for k, w in (got.get("waiting") or {}).items() if holds(k)}, "ok": not issues}


def cached_only(pctl, ctx, key: str, max_age: float):
    path = cache_file(ctx, key)
    with contextlib.suppress(OSError, ValueError, RecursionError):
        if clock.within(path.stat().st_mtime, max_age, pctl.now()):
            return safefs.load_json(path)
    return None


def read_events(pctl, ctx, n: int = 200) -> list[dict]:
    path = ctx.state / "events.jsonl"
    if not path.exists():
        return []
    out = []
    # the newest n lines, found from the end of at most EVENTS_TAIL bytes (root rotates the file at 5 MB)
    for line in pctl.read_lines(path, tail=pctl.EVENTS_TAIL, max_lines=max(1, int(n))):
        with contextlib.suppress(json.JSONDecodeError, RecursionError):  # a torn last line must never break readers
            rec = json.loads(line)
            if isinstance(rec, dict):
                out.append(rec)
    return out


def app_journal(pctl, ctx, app: str, env: str, service: str | None, n: int, fmt: str = "short-iso") -> str:
    """The last n journal lines of one of an app's containers, with the app's secret values taken out. Root reads and
    redacts them itself; the broker asks host control, which does the same as root and sends back only the redacted
    text (its user may read neither the system journal nor the values; a log that root cannot redact is not shown)."""
    pctl.validate_target(app, env)
    service = service or envstate.front(pctl, ctx, app, env)
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,30}", service):
        raise pctl.PctlError("invalid service name")
    argv = ["journalctl", "--no-pager", "-o", fmt, "-n", str(max(1, min(int(n), 2000))),
            f"CONTAINER_TAG=paas/{app}/{env}/{service}"]
    if pctl.in_broker() and os.environ.get("PAAS_HOSTCTL"):
        import hostctl
        p = hostctl.call(argv, timeout=60)
        if p.returncode in (1, 126) and not p.stdout:
            raise pctl.PctlError(f"logs of {app}/{env}/{service}: {(p.stderr or '').strip()[:300] or 'not available'}")
        return p.stdout
    pctl.load_redactions(ctx, app, env)
    return pctl.redact(pctl.run(argv, check=False).stdout)


def journal_redactor(pctl, ctx):
    """Host control's redaction of an app's container logs (root): the values the app runs with, then the patterns."""
    def redact_for(app: str, env: str, text: str) -> str:
        pctl.validate_target(app, env)
        pctl.load_redactions(ctx, app, env)
        return pctl.redact(text)
    return redact_for


def read_logs(pctl, ctx, app: str, env: str, service: str | None, n: int) -> list[str]:
    import loglost
    out = app_journal(pctl, ctx, app, env, service, n)
    return loglost.marked(pctl, ctx, [pctl.redact(l) for l in out.splitlines() if not l.startswith("-- ")])


def public_release(spec: dict) -> dict:
    return {k: v for k, v in spec.items() if not k.startswith("_")}


def backup_age_h(pctl, ctx) -> float | None:
    """Hours since the newest backup root knows of: the last successful run in its ledger, or the newest snapshot
    restic listed (after each backup and hourly); in the broker from root's copy of it. Never from the event log: a backup that
    the log still names may be of the server this one took over from. After a run that was not complete only the last complete
    one counts: its files' snapshot is new, and what it left out is not."""
    import backuprun
    rec, times = pctl.backup_record(ctx), []
    run_ = rec.get("run") if isinstance(rec.get("run"), dict) else {}
    snaps = rec.get("snapshots") if isinstance(rec.get("snapshots"), dict) else {}
    good = [(backuprun.complete(run_) or {}).get("ts")]
    if run_.get("ok") or not run_:
        good.append((snaps or {}).get("newest"))
    for t in good:
        with contextlib.suppress(ValueError, TypeError, AttributeError):
            times.append(dt.datetime.fromisoformat(str(t).replace("Z", "+00:00")).timestamp())
    times = [t for t in times if not clock.ahead(t, pctl.now())]       # one made while the clock was ahead is of no known age
    return (pctl.now() - max(times)) / 3600 if times else None


ALERT_STATE = "alerts.json"


ALERT_AGAIN_H = 24


def alert_findings(pctl, ctx, findings: list[dict], at: float | None = None) -> dict:
    """Turn the doctor's serious findings into events the owner is told about (notify): `doctor.finding` when a
    critical or high finding appears and again every ALERT_AGAIN_H hours while it lasts, `doctor.resolved` once it is
    gone. A finding is known by its title with the numbers masked ("Last backup is 31 h old" and "... 32 h old" are
    one finding), so a growing number does not re-alert every hour. The hourly audit timer runs this."""
    t = pctl.now() if at is None else at
    path = ctx.state / ALERT_STATE
    known = pctl.read_json(path, {}) or {}
    serious: dict[str, dict] = {}
    for f in findings:
        if f.get("severity") in ("critical", "high") and not f.get("unheard"):
            serious.setdefault(re.sub(r"\d+(?:[.,]\d+)?", "#", f["title"]), f)
    sent, resolved = [], []
    for key, f in serious.items():
        k = known.get(key) or {}
        if f.get("transient") and not k:            # seen once: remember it, alert if the next run still sees it
            known[key] = {"first": pctl.iso(), "sent": 0, "severity": f["severity"], "title": f["title"], "quiet": True}
            continue
        # re-send at once when a finding gets worse (high -> critical), otherwise once a day
        worse = k and f["severity"] == "critical" and k.get("severity") != "critical"
        if worse or not clock.within(k.get("sent", 0), ALERT_AGAIN_H * 3600, t):
            nxt = next((a.get("command") for a in f.get("actions") or [] if a.get("command")), "")
            ctx.event("doctor.finding", severity=f["severity"], title=f["title"], subject=f.get("subject", "platform"),
                      detail=str((f.get("observations") or [""])[0])[:300], next=nxt[:200], first=k.get("first") or pctl.iso())
            known[key] = {"first": k.get("first") or pctl.iso(), "sent": t, "severity": f["severity"], "title": f["title"]}
            sent.append(f["title"])
    for key in [x for x in known if x not in serious]:
        gone = known.pop(key)
        if gone.get("sent"):                        # never announced: nothing to resolve
            ctx.event("doctor.resolved", title=gone.get("title", key), since=gone.get("first"))
            resolved.append(gone.get("title", key))
    with contextlib.suppress(OSError):
        pctl.write_atomic(path, json.dumps(known))
    return {"sent": sent, "resolved": resolved,
            "open": sorted(v.get("title", k) for k, v in known.items() if v.get("sent"))}


def environment_report(pctl, ctx) -> dict:
    """What a bug report or a beta report needs to know about this server, and nothing that identifies it: no host
    name, address, domain, app name, key or path of the owner's (docs/beta.md). Read-only; works on a broken host."""
    def safe(f, default=None):
        try:
            return f()
        except Exception:                      # noqa: BLE001 - a report is most useful when something is broken
            return default
    def lines(path):                           # read whole and closed: no handle is left to the collector
        with safefs.ropen(path) as f:
            return f.read().splitlines()
    osr = safe(lambda: dict(l.rstrip().split("=", 1) for l in lines("/etc/os-release") if "=" in l), {}) or {}
    mem = safe(lambda: int(next(l for l in lines("/proc/meminfo") if l.startswith("MemTotal:")).split()[1]) // 1024)
    du = safe(lambda: shutil.disk_usage("/"))
    nested = safe(lambda: next((safefs.read_text(Path(f)).strip() for f in ("/sys/module/kvm_amd/parameters/nested",
                                                                       "/sys/module/kvm_intel/parameters/nested")
                                if Path(f).exists()), None))
    findings = safe(lambda: pctl.doctor_findings(ctx, fast=True), []) or []
    ready = safe(lambda: pctl.readiness(ctx), {}) or {}
    import services as svcs
    kinds: dict[str, int] = {}
    for sv in safe(lambda: svcs.all_services(ctx), []) or []:
        kinds[sv.get("kind", "?")] = kinds.get(sv.get("kind", "?"), 0) + 1
    timers = {t: safe(lambda t=t: pctl.run(["systemctl", "is-enabled", f"paas-{t}.timer"], check=False).stdout.strip())
              for t in ("reconcile", "watchdog", "metrics", "audit", "backup", "autodeploy")}
    edge = "direct" if ctx.p.get("direct_https") else ("tunnel" if (safe(lambda: pctl.edge_state(ctx).get("domain")) or
                                                                     safe(lambda: pctl.run(["systemctl", "is-active", "paas-tunnel"], check=False).stdout.strip()) == "active") else "none")
    return {
        "schema": "paas.report/v1", "version": pctl.VERSION,
        "installed": safe(lambda: {k: v for k, v in (pctl.read_json(Path("/var/lib/paas/install.json"), {}) or {}).items()
                                   if k in ("release", "version", "ts")}),
        "os": f"{osr.get('ID', '?')} {osr.get('VERSION_ID', '?').strip(chr(34))}", "kernel": os.uname().release,
        "arch": os.uname().machine,
        "virtualization": safe(lambda: pctl.run(["systemd-detect-virt"], check=False).stdout.strip() or "none"),
        "cpus": os.cpu_count(), "memory_mb": mem,
        "disk_gb": {"total": du.total // 2**30, "free": du.free // 2**30} if du else None,
        "kvm": os.path.exists("/dev/kvm"), "nested_kvm": nested,
        "docker": safe(lambda: pctl.run(["docker", "version", "--format", "{{.Server.Version}}"], check=False).stdout.strip() or None),
        "build_isolation": ctx.p.get("build_isolation", "vm"), "edge": edge,
        "apps": len(safe(lambda: pctl.all_active(ctx), []) or []), "services": kinds, "timers": timers,
        "doctor": {sev: sum(1 for f in findings if f.get("severity") == sev) for sev in ("critical", "high", "medium", "low")},
        "readiness": {"ready": ready.get("ready"), "total": ready.get("total"),
                      "open": [i["id"] for i in ready.get("items", []) if not i.get("ok")]},
    }


# what the tools root runs read as a user's settings from $HOME, which up to 0.22.0 was the state tree for root's
# units: Python's user site-packages (ufw and certbot are Python), curl, rsync's option aliases, git, dpkg,
# wget, dig, the netrc file of curl and git, the XDG settings folder they share, cloudflared, and gpg's and Docker's
# folders (read when GNUPGHOME or DOCKER_CONFIG is not set). The platform writes none of these there.
HOME_SETTINGS = (".local", ".config", ".curlrc", ".popt", ".gitconfig", ".git-credentials", ".dpkg.cfg", ".wgetrc",
                 ".digrc", ".netrc", ".cloudflared", ".gnupg", ".docker")


def home_settings_left(ctx) -> list[str]:
    """The names of HOME_SETTINGS present at the top of the state tree (lstat: a link counts, and is not followed)."""
    out = []
    for name in HOME_SETTINGS:
        with contextlib.suppress(OSError):
            os.lstat(ctx.state / name)
            out.append(name)
    return out


def doctor_findings(pctl, ctx, st: dict | None = None, cap: dict | None = None, fast: bool = False) -> list[dict]:
    """What needs attention, each with its next step (doctor.py). fast=True never blocks on the expensive drift render."""
    import doctor
    return doctor.findings(pctl, ctx, st, cap, fast)


def signals_store(pctl, ctx, minutes: int) -> dict:
    """Fold new proxy access-log lines into the per-minute histogram store (cursor-based, tmpfs)."""
    import intel
    path = ctx.run / "cache" / "signals.json"
    # one folder at a time: a concurrent caller waits, then folds only what arrived meanwhile
    with pctl.flocked(path.with_suffix(".lock")):
        store: dict = pctl.read_json(path, {}, values=8_000_000) or {}   # a day of per-minute histograms per host
        store = store if isinstance(store, dict) else {}
        want = pctl.now() - minutes * 60
        if store.get("v") != 2 or not store.get("cursor") or store.get("covered_from", pctl.now()) > want + 60:
            store = {"v": 2, "covered_from": want, "m": {}}  # (re)build for a window not yet covered
        store["cursor"] = intel.fold_files(store, str(pctl.EDGE_ACCESS_LOG), store.get("cursor"), want)
        store["covered_from"] = max(store["covered_from"], pctl.now() - intel.SIG_KEEP_MIN * 60)
        with contextlib.suppress(OSError):
            pctl.write_atomic(path, json.dumps(store, separators=(",", ":")))
        return store


def signals_data(pctl, ctx, app: str, env: str, minutes: int = 60) -> dict:
    import intel
    pctl.validate_target(app, env)
    minutes = max(1, min(int(minutes), intel.SIG_KEEP_MIN))
    hosts = set(pctl.routes_table(ctx).get(f"{app}/{env}", {}).get("hosts", []))
    rel = intel.window_signals(pctl.signals_store(ctx, minutes), hosts, pctl.now() - minutes * 60)
    act = ctx.active(app, env) or {}
    cur, prev = act.get("release"), act.get("previous")
    out = {"app": app, "env": env, "minutes": minutes, "current": cur, "previous": prev, "releases": rel, "verdict": None}
    if cur in rel and prev in rel:
        out["verdict"] = intel.regression_verdict(rel[cur], rel[prev])
    return out


def traffic_data(pctl, ctx, minutes: int = 30) -> dict:
    """Live traffic for Bridge: requests per minute for every routed app environment (intel.traffic)."""
    import intel
    minutes = max(1, min(int(minutes), 180))
    routes = {key: set(r.get("hosts", [])) for key, r in pctl.routes_table(ctx).items()}
    return intel.traffic(pctl.signals_store(ctx, minutes + 1), routes, pctl.now(), minutes)


def approve(pctl, ctx, app: str, env: str, rid: str) -> str:
    pctl.validate_target(app, env)
    pend = pctl.read_json(ctx.env_dir(app, env) / "pending.json") or {}
    if re.fullmatch(r"[0-9a-f]{12,64}", rid or "") and str(pend.get("release") or "").startswith(rid):
        rid = pend["release"]                 # the short form status and the doctor print
    if not pctl.RID_RE.match(rid or ""):
        raise pctl.PctlError("invalid release id")
    if pend.get("release") != rid:  # only what is actually waiting can be approved
        raise pctl.PctlError(f"{app}/{env}: release {rid[:12]} is not awaiting approval",
                        hint=f"pctl status shows pending releases; current: {str(pend.get('release') or 'none')[:12]}")
    f = ctx.env_dir(app, env) / "approvals" / rid
    first = not f.exists()                          # somebody else may have been faster: one yes is enough
    pctl.write_atomic(f, pctl.iso())
    import holds
    holds.resume(pctl, ctx, app, env, rid)          # approving a release is asking for it, also one left before
    if first:
        ctx.event("deploy.approved", app=app, env=env, release=rid)
    return rid
