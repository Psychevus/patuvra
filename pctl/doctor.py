"""The doctor: every check on its own, and what could not be checked is an answer too.

Until 0.25 the checks ran one after the other in one function: the first that raised ended the whole answer, and those in
`suppress(Exception)` left without a word (OPX-15 of the reassessment). With Docker down `pctl doctor` printed one log line, no
disk, timer or backup was looked at, and the hourly run that tells the owner about serious findings told nothing. Now a check
that cannot be made is a finding, and Docker not answering is the first and most serious one, with the list of what it hides.

    findings(p, ctx, st, cap, fast)     what `pctl doctor`, Bridge, MCP and the hourly alerts show
    CHECKS                              the checks beyond intel.doctor's, in the order they are shown
"""
from __future__ import annotations

import contextlib
import json
import shutil
import sqlite3
from pathlib import Path

import dockerdown
import issues
import lostdata
import machine
import readmodels
import safefs

NO_STATUS = {"proxy": None, "apps": [], "host": {}}


class Run:
    """One doctor's visit: what was found, and what could not be looked at."""

    def __init__(self, p, ctx, fast: bool):
        self.p, self.ctx, self.fast = p, ctx, fast
        self.out: list[dict] = []
        self.missed: list[tuple[str, str]] = []
        self.pair: dict = {}                    # what this server is beside another one (standbycare.role)

    def ask(self, what: str, fn, default=None):
        try:
            return fn()
        except Exception as e:  # noqa: BLE001 - said below, as "could not be checked"
            self.missed.append((what, f"{type(e).__name__}: {e}" if not isinstance(e, self.p.PctlError) else str(e)))
            return default

    def say(self, *a, first: bool = False, **kw) -> None:
        f = issues.finding(*a, **kw)
        self.out.insert(0, f) if first else self.out.append(f)


def findings(p, ctx, st: dict | None = None, cap: dict | None = None, fast: bool = False) -> list[dict]:
    """fast=True never blocks on the expensive drift render (UI path); a warm-up thread fills the cache."""
    import intel
    r = Run(p, ctx, fast)
    st = st or r.ask("the state of the apps", lambda: p.status(ctx), None) or {**NO_STATUS, "docker": p.docker_answers()[0]}
    cap = cap or r.ask("the capacity", lambda: p.capacity(ctx, st), {}) or {}
    aud = r.ask("what is reachable from outside (audit)", lambda: p.audit_cached(ctx, 60), {}) or {}
    dr = r.ask("the difference between Git and what runs", lambda: _drift(p, ctx, fast), {"issues": [], "pending": True})
    keys = _environments(p, ctx)
    hist = {f"{a}/{e}": ctx.history(a, e)[-30:] for a, e in keys}
    since = {f"{a}/{e}": (ctx.active(a, e) or {}).get("since", "") for a, e in keys}
    events = r.ask("the event log", lambda: p.read_events(ctx, 400), []) or []
    bk = r.ask("the backups", lambda: p.cached(ctx, "backup_status", 60, lambda: p.backup_status(ctx)), {}) or {}
    go = r.ask("the state repository", lambda: p.cached(ctx, "gitops_status", 60, lambda: p.gitops_status(ctx)), {}) or {}
    age = r.ask("the age of the last backup", lambda: p.backup_age_h(ctx))
    ports = {k: _port(p, ctx, k) for k in hist}
    au = st.get("automation")
    import standbycare
    r.pair = r.ask("its part in a pair of servers", lambda: standbycare.role(p, ctx), {}) or {}
    lost = lostdata.findings(p, ctx) if st.get("docker", True) else []        # else it was written down of an earlier start
    stopped = r.pair.get("fence") or lost     # its apps, services and jobs are down for one reason: one finding says so, not one for each of them
    if r.pair.get("waiting") or r.pair.get("fence"):  # what runs here on its own, and what is backed up, comes with the takeover: off is right until then
        au, bk, age = {**(au or {}), "mode": "standby"}, {}, 0.0
    if stopped:
        st, dr = {**st, "apps": []}, {"issues": []}
    r.out = lost + intel.doctor(st, aud, dr, cap, hist, events, age, since, au, bk, go, ports=ports)
    quiet = [c for c in OF_WHAT_RUNS if stopped and not (lost and c is _backups)]
    for what, check in CHECKS:
        if check not in quiet:
            r.ask(what, lambda c=check: c(r, st, bk))
    _missed(r, st)
    return sorted(r.out, key=lambda f: issues.SEVERITIES.get(f["severity"], 0))         # the worst first; else as they were found


def _drift(p, ctx, fast: bool) -> dict:
    if not ctx.repo.exists():
        return {"issues": []}
    if fast:
        return readmodels.drift_read(p, ctx, 600)
    return p.drift_cached(ctx, 120)


def _environments(p, ctx) -> list[tuple[str, str]]:
    """Environments something serves, and those Git asks for whose first deploy failed."""
    import envstate
    dec = (p.read_json(ctx.state / "last_reconcile.json", {}) or {}).get("decisions")
    return sorted({*p.all_active(ctx), *((a, e) for a, e, _ in envstate.absent(p, ctx, dec if isinstance(dec, dict) else {}))})


def _port(p, ctx, key: str) -> int | None:
    import envstate
    app, env = key.split("/", 1)
    last = next((h for h in reversed(ctx.history(app, env)[-5:]) if h.get("result") == "failed"), None)
    return envstate.port_of(p, ctx, app, env, (last or {}).get("release")) if last else None


DOWN_AFTER = 3               # watchdog passes, one a minute: a restart of the daemon is not an outage


def docker_watch(p, ctx) -> str | None:
    """The watchdog's first question on every pass; what Docker said instead of an answer, or None. After DOWN_AFTER passes
    the owner is told, once, and told again when it is back: until 0.25 a daemon that stayed down told nobody. What a
    container prints has nowhere to go meanwhile: dockerdown makes room for it, and starts a daemon that hangs again."""
    dockerdown.widen()
    f = ctx.state / "docker-down.json"
    was = p.read_json(f, {}) or {}
    ok, why = p.docker_answers()
    if not ok:
        n = int(was.get("passes") or 0) + 1
        rec = {**was, "since": was.get("since") or p.iso(), "first": was.get("first") or p.now(), "passes": n,
               "told": bool(was.get("told")) or n >= DOWN_AFTER}
        if rec["told"] and not was.get("told"):
            ctx.event("host.docker_down", since=rec["since"], error=why or "no answer", next="systemctl status docker")
        p.write_atomic(f, json.dumps(rec))                      # before the restart: this run may end in the middle of it
        if not dockerdown.restart(p, ctx, rec, p.now()):
            return why or "no answer"
        p.write_atomic(f, json.dumps(rec))
        was = rec
        ok, why = p.docker_answers()
        if not ok:
            return why or "no answer"
    if was:
        f.unlink(missing_ok=True)
        if was.get("told"):
            ctx.event("host.docker_up", since=was.get("since"))
    return dockerdown.renew(p, ctx, p.now())


def unwritable(p, ctx, why: str) -> None:
    """The watchdog's pass ended because the disk takes nothing: full, or read-only since it reported an error. Up to 0.26's
    own tests that was a line in the journal every minute and nobody was told. Once in six hours; the run tree, where that
    is remembered, is memory."""
    import clock
    f = ctx.run / "disk-unwritable.json"
    if clock.within((p.read_json(f, {}) or {}).get("t"), 6 * 3600, p.now()):
        return
    with contextlib.suppress(OSError):
        p.write_atomic(f, json.dumps({"t": p.now()}))
    with contextlib.suppress(OSError):            # it cannot be written to the event log either: it is sent all the same
        ctx.event("host.disk_unwritable", error=why, next="df -h; journalctl -k | grep -iE 'error|remount'")


def _missed(r: Run, st: dict) -> None:
    down = st.get("docker") is False
    if down:
        because = [w for w, _ in r.missed]
        ok, why = r.p.docker_answers()
        home = dockerdown.home()
        off = lostdata.unmounted(home)
        r.say("critical", "Docker does not answer",
              [why or "the Docker daemon gave no answer a moment ago",
               *([f"/etc/fstab names a disk for {', '.join(off)}, and it is not mounted: what Docker has is on it, and without it Docker does not start"]
                 if off else []),
               "nothing can be deployed, restarted or looked at until it does; containers it had started may be down with it",
               *([f"not checked because of it: {'; '.join(because)}"] if because else [])],
              [{"text": "The disk with Docker's data was not there when the server started" if off else "The daemon stopped or hangs, or its disk is full",
                "confidence": "high" if off else "medium"}],
              lostdata.ways() if off else
              [issues.act("systemctl status docker"), issues.act("journalctl -u docker -n 100"), issues.act(f"df -h {home}"),
               issues.act("systemctl restart docker", "changes-state", "containers come back by themselves; the watchdog checks them")],
              subject="docker", first=True)
        return
    if r.missed:
        n = len(r.missed)
        r.say("medium", f"{'A check' if n == 1 else f'{n} checks'} of the doctor could not be made",
              [f"{w}: {r.p.redact(why)[:240]}" for w, why in r.missed[:8]] + ["what they would have found is not known"],
              actions=[issues.act("pctl doctor", "safe", "again; if it stays: pctl report")], subject="doctor")


# ------------------------------------------------------------------------------------------------------ the checks
def _unreadable(r: Run, st, bk) -> None:
    import desired
    import safefs
    said = set()
    for mark in sorted((r.ctx.state / "apps").glob("*/*/desired-state-failed")):
        with contextlib.suppress(OSError, ValueError, IndexError):
            body = safefs.read_text(mark).split("\n", 1)[1]
            info = safefs.loads(body, str(mark)) if len(body) <= 1 << 16 else {}   # root writes a few hundred bytes
            key = f"{mark.parent.parent.name}/{mark.parent.name}"
            said.add(mark.parent.parent.name)
            serves = r.ctx.active(*key.split("/", 1))
            # this names the cause precisely; drop drift's generic "cannot render" guess for the same target
            for f in r.out:
                f["observations"] = [o for o in f.get("observations", []) if not str(o).startswith(f"{key}: cannot render desired state")]
            r.out = [f for f in r.out if f.get("observations")]
            r.say("medium", f"{key}: the desired state in Git cannot be applied",
                  [f"commit {(info.get('commit') or '?')[:12]}, {info.get('ts')}: {info.get('error', '')[:240]}",
                   (f"release {str(serves['release'])[:12]} keeps serving, unchanged" if serves else "nothing serves this environment yet")
                   + "; reconcile tries on every run and reports this once per commit"],
                  actions=[issues.act(f"pctl validate {key.split('/')[0]}"),
                           issues.act("fix the app's files in Git and push: the next reconcile applies them", "changes-state")], subject=key)
    for app in r.p.list_apps(r.ctx.repo) if r.ctx.repo.exists() and not desired.unfinished(r.ctx.repo) else []:
        try:                                       # one that serves nothing has no environment to say it for
            r.p.load_paas(r.ctx.repo, app)
        except r.p.PctlError as e:
            if app not in said:
                r.say("medium", f"{app}: its files in Git cannot be applied", [str(e)[:300], "none of its environments is deployed until they can be"],
                      actions=[issues.act(f"pctl validate {app}"), issues.act("fix the file in Git and push", "changes-state")], subject=app)


def _settings(r: Run, st, bk) -> None:             # a key this release does not know is one that does nothing
    import knownkeys
    r.out += knownkeys.findings(r.p, r.ctx)


def _state_repository(r: Run, st, bk) -> None:
    import desired
    found = desired.findings(r.p, r.ctx)
    if found:                       # the cause is named: not also "the job failed, see its journal"
        r.out = [f for f in r.out if f["title"] != "Background job 'reconcile' failed"]
    import removal
    r.out += found + removal.findings(r.p, r.ctx)


def _guard(r: Run, st, bk) -> None:                 # the Docker guard: refusals, or not installed (dockerguard.py)
    import dockerguard
    for f in dockerguard.findings(r.ctx.state, dockerguard.installed() or not Path("/run/systemd/system").is_dir()):
        r.say(f["severity"], f["title"], f["observations"], actions=[issues.act(a, "safe") for a in f.get("actions", [])], subject=f["kind"])


def _legacy_key(r: Run, st, bk) -> None:            # keys in Bridge's store that nothing uses
    import integrations
    for pid in integrations.unused(r.ctx):
        name, link = integrations.RETIRED[pid]
        r.say("low", f"Bridge keeps a {name} key that nothing uses",
              ["earlier versions asked for it and no version ever used it"],
              actions=[issues.act(f"sudo pctl integrations disconnect {pid}", "changes-state", f"then revoke the key: {link}")],
              subject="integrations")
    if integrations.legacy_key(r.ctx):
        r.say("medium", "Bridge still keeps the R2 key it was given before 0.24",
              ["the integration store holds a key to the backups' bucket, and Bridge's broker can "
               "decrypt it: it writes and deletes every object no lock rule covers",
               "nothing uses it since 0.24: root reads the backups' key from backup.env and proves "
               "the lock with it"],
              actions=[issues.act("sudo pctl integrations disconnect r2 (or Bridge > Integrations > "
                                 "Remove the old key), then revoke it in Cloudflare if backup.env "
                                 "does not use the same one", "changes-state", "owner")], subject="integrations")


def _broker_access(r: Run, st, bk) -> None:         # the broker's own user: entries it lacks or must not have
    import brokeraccess
    for f in brokeraccess.findings(r.ctx, r.p.now()):
        r.say(f["severity"], f["title"], f["observations"], [], [issues.act(f["action"], "changes-state", "")], subject="broker-access")


def _root_home(r: Run, st, bk) -> None:             # settings left where root's home was, up to 0.22.0
    left = r.p.home_settings_left(r.ctx)
    if left:
        r.say("medium", "Tools' settings are in the state tree, which was root's home up to 0.22.0",
              [f"{', '.join(left)} in {r.ctx.state}: up to 0.22.0 root's units had this folder as home, "
               "and the tools they run (ufw, curl, rsync, git) read such files as their settings; "
               "nothing reads them since 0.23, and the platform never writes them",
               "the console broker can write here: look at what they hold, then remove them"],
              actions=[issues.act(f"ls -la {r.ctx.state}  (then remove what the platform did not write)", "safe")], subject="root-home")


def _release_integrity(r: Run, st, bk) -> None:     # a running release that is not what root wrote
    p, ctx, refused = r.p, r.ctx, []
    for a, e in p.all_active(ctx):
        rid = (ctx.active(a, e) or {}).get("release", "")
        if p.RID_RE.match(rid) and p.stored_spec(ctx, a, e, rid) is None:
            refused.append(f"{a}/{e}: release {rid[:12]}")
    if refused:
        r.say("high", "A running release's stored files are not the ones root wrote",
              [", ".join(refused[:6]),
               "its spec cannot be read or no longer matches its id, its secrets file its digest, or a binding names "
               "another environment's role: root uses nothing of it (no revive, no rollback to it, "
               "no secrets restored, no scheduled jobs). It serves on over the route the edge had; after a restart of the "
               "server it does not come back",
               "only root writes there: a disk that fails (dmesg), a copy that was cut off, or an edit by hand"],
              actions=[issues.act("pctl events -n 200", "safe", "release.refused says why"),
                       issues.act("pctl reconcile", "changes-state", "writes the files again from Git when Git asks for that release"),
                       issues.act("pctl deploy " + refused[0].split(":")[0].replace("/", " "), "changes-state",
                                  "otherwise: what Git asks for now takes its place")],
              subject="release-integrity")


def _image_gc(r: Run, st, bk) -> None:              # the daily image collection failed
    import imagegc
    last = imagegc.status(r.p, r.ctx)
    if last.get("error"):
        r.say("medium", "Old images are not being removed",
              [f"the last collection ({last.get('ts')}) failed: {last['error'][:200]}",
               "images no release needs stay in the registry and in Docker's store until one "
               "succeeds; the disk fills a little with every deploy"],
              actions=[issues.act("pctl image-gc", "safe", "what would go and why the rest stays"),
                       issues.act("pctl image-gc --apply", "changes-state")], subject="image-gc")
    settled = last.get("settled") if isinstance(last.get("settled"), dict) else {}
    if settled.get("skipped"):                      # a registry left with the settings it was started with
        r.say("medium", "The image registry still runs with its old settings",
              [f"the last settle ({settled.get('ts')}) left it as it was: {str(settled['skipped'])[:200]}",
               "it may still accept deletes from the image intake (R11-27), and image-gc does "
               "not collect a registry it does not recognise as this server's own"],
              actions=[issues.act("sudo pctl image-gc --settle", "changes-state",
                                 "creates the registry again on its volume (seconds; images stay)")], subject="image-registry")


def _registry(r: Run, st, bk) -> None:              # this server's own, when the watchdog cannot bring it back
    import registrykeep
    if found := registrykeep.finding(r.p, r.ctx):
        r.out.append(found)


def _uploads(r: Run, st, bk) -> None:               # images whose job did not say which one it delivered (R14-88)
    import uploads
    apps = uploads.unsaid(r.ctx)
    if apps:
        r.say("medium", "GitHub's signature does not cover the images some apps deploy",
              [f"{', '.join(apps)}: the ship.py in the repository is from before 0.26: it says for which commit it runs, not "
               "which image it delivers, so somebody who had taken over the image intake could put another in its place",
               "with the new file the job says it, GitHub signs it, and root takes nothing else from then on"],
              actions=[issues.act("cp templates/github/ship.py YOUR-REPOSITORY/.github/deploy/ship.py", "safe",
                                  "then commit and push; nothing changes on this server")], subject="uploads")


def _backups(r: Run, st, bk) -> None:               # the last run's parts, old dumps, data no backup takes
    import backuprun
    r.out += backuprun.findings(r.p, r.ctx, bk)


def _attention(r: Run, st, bk) -> None:             # what waits for a person: kept evidence, held canaries,
    import attention                                # cut-off release commands, migrations
    r.out += attention.findings(r.p, r.ctx, missed=r.missed)


def _jobs(r: Run, st, bk) -> None:                  # scheduled jobs: a failing or missed job (jobs.py)
    import jobs
    r.out += jobs.findings(r.p, r.ctx)


def _pitr(r: Run, st, bk) -> None:                  # a point-in-time replace that was cut off (pitr.py)
    import pitr
    for f in pitr.pending_findings(r.ctx):
        r.say(f["severity"], f["title"], f["observations"], actions=[issues.act(a, "safe") for a in f.get("actions", [])], subject=f["kind"])


def _standby(r: Run, st, bk) -> None:               # a warm standby that falls behind, a primary that is silent, a fence
    r.out += r.pair.get("findings") or []


def _services(r: Run, st, bk) -> None:
    import services
    import svcrecord
    for name, why in svcrecord.unusable(services, r.ctx).items():
        r.say("high", f"The record of the service {name} cannot be used",
              [why, "it is not backed up, not started again when it stops, and no app can be deployed that uses it; "
                    "its container and its data are left alone"], [],
              [issues.act("pctl service check", "safe"),
               issues.act(f"put {services.state_dir(r.ctx) / name / 'service.json'} back from the newest backup", "changes-state",
                          "docs/runbooks/troubleshooting.md, \"A record cannot be read\"")], subject=f"service/{name}")
    for svc in services.all_services(r.ctx):
        key = f"svc_health_{svc['name']}"
        h = r.p.cached_only(r.ctx, key, 600) if r.fast else \
            r.ask(f"the {svc['kind']} service {svc['name']}", lambda n=svc["name"], k=key: _health(r, n, k))
        for f in (x for x in (h or {}).get("findings", []) if x.get("about") != "backup"):     # said above, by its cause
            r.say(f["severity"], f"{svc['kind']}/{svc['name']}: {f['title']}", f["observations"] + [f["why"]], [],
                  [issues.act(f["action"], "safe", "")], subject=f"service/{svc['name']}")


def _health(r: Run, name: str, key: str) -> dict:
    """The service's state, two minutes old at most. One that is down is looked at again: it may be back since, and
    the hourly run would send the owner a message about it."""
    import services
    h = r.p.cached(r.ctx, key, 120, lambda: services.health(r.p, r.ctx, name))
    if any(f["severity"] in ("critical", "high") for f in h.get("findings", [])):
        h = r.p.cached(r.ctx, key, 0, lambda: services.health(r.p, r.ctx, name))
    return h


def _throttle(r: Run, st, bk) -> None:              # CPU quota: see samples.throttle_findings()
    import samples
    with contextlib.suppress(sqlite3.Error, OSError):         # no samples yet
        with contextlib.closing(samples.open_ro(r.ctx)) as mdb:          # closed when the samples table is missing too
            r.out += samples.throttle_findings(mdb, st.get("apps", []), r.p.now())


def _outside(r: Run, st, bk) -> None:               # what a visitor sees (results only; the metrics timer does the network part)
    plans = r.ctx.p.get("watch_plans") or {}
    for x in (r.p.read_json(r.ctx.state / "external.json", {}) or {}).get("results", []):
        if not x.get("ok"):
            plan = [f"your plan for it: {str(plans[x['host']])[:200]}"] if plans.get(x["host"]) else []
            r.say("high", f"{x['host']} is not working for visitors", x.get("problems", [])[:4] + plan,
                  [{"text": "seen from outside at " + str(x.get("ts")), "confidence": "high"}],
                  [issues.act("pctl watch --now", "safe", "check again now")], first=True)


def _machine(r: Run, st, bk) -> None:               # drift against its measured profile, and a memory budget that fits it
    p, ctx = r.p, r.ctx
    if why := machine.why_not():
        r.say("info", "No release has been tried on this server's processor", [why, "keep nothing here that you cannot lose"], [], [])
    for x in (p.read_json(ctx.state / "host-drift.json", {}) or {}).get("findings", []):
        r.say(x["severity"], x["title"], [x["detail"]], [], [issues.act(x.get("do") or "pctl host --measure", "safe", x["next"])])
    hp = p.read_json(ctx.state / "host-profile.json", None)
    if not hp:
        return
    import hostprofile
    others = p.other_workloads()
    safe = hostprofile.safe_budget_now_mb(hp["character"]["memory"], sum(x["mb"] for x in others)) << 20
    conf = p.parse_size(ctx.p["memory_budget"])
    if conf > safe:
        held = ", ".join(f"{x['name']} {x['mb']} MB" for x in others[:4])
        r.say("high", "Memory budget promises more than this machine can hold",
              [f"memory_budget {p.fmt_bytes(conf)} > safe budget now {p.fmt_bytes(safe)}"
               + (f" (other workloads on this host hold memory: {held})" if held else ""),
               "admitted apps and databases could push the host into swapping or the OOM killer"],
              [], [issues.act(f"set memory_budget = \"{max(1, safe >> 30)}g\" in /etc/paas/platform.toml, "
                             "or stop or move the other workloads", "changes-state", "")], first=True)


def _disks(r: Run, st, bk) -> None:
    """The file systems the state, Docker and the repository live on, when they are not the root's."""
    import intel
    import os
    places = (r.ctx.state, Path(dockerdown.home()), r.ctx.git_home, Path("/var/log"))
    _many_files(r, (Path("/"), *places))
    seen = {os.stat("/").st_dev}
    for path in places:
        with contextlib.suppress(OSError):
            if _read_only(os.path.realpath(path)):
                r.say("critical", f"The disk of {path} is read-only",
                      ["what runs goes on until it has to write; nothing can be deployed, healed or backed up",
                       "Linux does this by itself when a disk reports errors"],
                      [{"text": "The disk or the storage behind it fails", "confidence": "high"}],
                      [issues.act("journalctl -k | grep -iE 'error|remount'", "safe", "what the kernel saw"),
                       issues.act("pctl recovery list", "safe", "the newest backup, before anything is repaired")], subject="disk", first=True)
            dev = os.stat(path).st_dev
            if dev in seen:
                continue
            seen.add(dev)
            du = shutil.disk_usage(path)
            for f in intel.host_pressure({"disk_free": du.free, "disk_total": du.total}):
                r.out.append({**f, "title": f"The disk of {path} is almost full"})


def _read_only(path: str) -> bool:
    """The file system itself takes no writes: by its own options, not by the mount's. Bridge's broker runs in a unit that sees most
    of the server mounted read-only (ProtectSystem=strict), and called three healthy disks broken. `emergency_ro`: what ext4 says
    on newer kernels after an error, without the ordinary flag."""
    best, opts = "", set()
    for line in safefs.read_text(Path("/proc/self/mountinfo")).splitlines():
        mount, _, disk = line.partition(" - ")
        at = mount.split()[4].replace("\\040", " ")
        if len(at) >= len(best) and (path == at or path.startswith(at.rstrip("/") + "/")):
            best, opts = at, set(disk.split()[-1].split(","))
    return bool(opts & {"ro", "emergency_ro"})


def _many_files(r: Run, places) -> None:
    """A file system has room for so many files, however small they are: with none left it says "no space" with half of the disk
    free. Images of apps with a node_modules tree, and build caches, are what gets there. Some have no such number (btrfs)."""
    import os
    seen = set()
    for path in places:
        with contextlib.suppress(OSError):
            v, dev = os.statvfs(path), os.stat(path).st_dev
            if dev in seen or not v.f_files:
                continue
            seen.add(dev)
            share = v.f_favail / v.f_files
            if share < 0.10:
                r.say("critical" if share < 0.03 else "high", f"The disk of {path} has almost no room for more files",
                      [f"{v.f_favail:,} of {v.f_files:,} files can still be made ({share:.0%}), whatever free space the disk shows",
                       "after the last one every new file fails with \"No space left on device\": deploys, backups, databases"],
                      [{"text": "Very many small files: old images and build caches of apps with a node_modules tree", "confidence": "medium"}],
                      [issues.act("df -i", "safe", "how many files each disk holds"),
                       issues.act("pctl image-gc --apply", "changes-state", "removes images no release and no way back needs"),
                       issues.act("pctl build cache --apply", "changes-state", "removes the build caches the limits name"),
                       issues.act("docker builder prune --filter until=168h", "changes-state", "frees Docker's own build cache")],
                      subject=f"files:{path}", first=share < 0.03)


def _memory(r: Run, st, bk) -> None:                 # containers that ran into their limit in the last day
    import outofmemory
    for f in outofmemory.findings(r.p, r.ctx):
        r.say(f["severity"], f"{f['who']} ran out of memory" + (f" {f['n']} times" if f["n"] > 1 else ""),
              [(f"it reached its limit of {f['limit']}" if f["limit"] else "its limit or the server's memory was reached")
               + f", and the kernel stopped a process in it, last {r.p.iso(f['last'])}",
               "what it was doing ended without an answer"],
              [{"text": "Its limit is too low for what it does, or it keeps memory it no longer uses", "confidence": "medium"}],
              [issues.act(f["next"], *(("write", "a higher limit") if f["limit"] else ("safe", "what it says"))),
               issues.act("pctl capacity", "safe", "what the machine has left")],
              subject=f"memory:{f['who']}")


def _logs(r: Run, st, bk) -> None:                   # lines that the journal did not take, or not for long
    import loglost
    r.out += loglost.findings(r.p, r.ctx)


def _down(r: Run, st, bk) -> None:                  # what the watchdog cannot start again, and what runs and nobody gets through to
    import bringback
    import forwarding
    import fwrules
    import overload
    import reach
    import restarts
    r.out += bringback.findings(r.p, r.ctx, st.get("apps") or []) + restarts.findings(r.p, r.ctx) + fwrules.findings(r.p, r.ctx) + reach.findings(r.p, r.ctx)
    r.out += forwarding.findings(r.p, r.ctx) + overload.findings(r.p, r.ctx)


def _host_dirs(r: Run, st, bk) -> None:             # directories of this server an app was given and cannot use
    import hostdirs
    r.out += hostdirs.findings(r.p, r.ctx)


def _release(r: Run, st, bk) -> None:               # the release on disk, its bytecode, units of the platform that failed
    import installed
    import newrelease
    r.out += installed.findings(r.p, r.ctx, [j["name"] for j in (st.get("automation") or {}).get("jobs", [])])
    r.out += newrelease.findings(r.p, r.ctx) + newrelease.left(r.p, r.ctx)


def _orphan_credentials(r: Run, st, bk) -> None:
    """Sealed database credentials whose service no longer exists, and is not on record as deleted either: the backups of that one are put back
    with them."""
    import services
    import svcrestore
    if not services.secret_dir(r.ctx).is_dir():
        return
    r_ = r.p.run(["docker", "volume", "ls", "-q", "--filter", "name=paas-svc-"], check=False)
    kept = r_.stdout.split() if r_.returncode == 0 else None      # no answer: nothing is called superfluous
    orphans = sorted(d.name for d in services.secret_dir(r.ctx).iterdir()
                     if d.is_dir() and not d.name.startswith(".")              # .retired-*: its backups are put back with them
                     and not (services.state_dir(r.ctx) / d.name / "service.json").exists() and not svcrestore._retired(services, r.ctx, d.name)
                     and kept is not None and services._volume(d.name) not in kept)     # its data is kept: only these open it
    if orphans:
        r.say("low", "Credentials kept for services that no longer exist",
              [f"{len(orphans)} sealed credential set(s) without a service: {', '.join(orphans[:6])}",
               "their data is not on this server any more; they are encrypted, but a credential nobody uses is one more thing that can leak"],
              [], [issues.act(f"rm -r {services.secret_dir(r.ctx)}/<name>  (after checking the name)", "changes-state", "")])


def _network(r: Run, st, bk) -> None:               # cached by the metrics timer; the console cannot read the firewall itself
    for x in (r.p.read_json(r.ctx.state / "network.json", {}) or {}).get("findings", []):
        r.say(x["severity"], x["title"], [x["detail"]], [], [issues.act(x["command"], "changes-state", x["next"]) if x.get("command") else issues.act("pctl net --probe", "safe", x["next"])],
              first=issues.SEVERITIES.get(x["severity"], 3) <= 1)


def _networks(r: Run, st, bk) -> None:
    import netroom
    r.out += netroom.findings(r.p, r.ctx)


def _front_door(r: Run, st, bk) -> None:            # the Docker-independent request path (0.6): its two host services must run
    units = r.p.cached(r.ctx, "edge_units", 60, lambda: {u: r.p.run(["systemctl", "is-active", u], check=False).stdout.strip()
                                                         for u in ("paas-edge.socket", "paas-routes.service")})
    if Path("/etc/systemd/system/paas-edge.socket").exists() and units.get("paas-edge.socket") != "active":
        r.say("critical", "Front door is closed", ["paas-edge.socket is " + str(units.get("paas-edge.socket"))],
              [{"text": "the socket unit was stopped or failed to bind 127.0.0.1:8080", "confidence": "medium"}],
              [issues.act("systemctl start paas-edge.socket", "changes-state", "reopen 127.0.0.1:8080")], first=True)
    if Path("/etc/systemd/system/paas-routes.service").exists() and units.get("paas-routes.service") != "active":
        r.say("medium", "Route address watcher is not running",
              ["paas-routes.service is " + str(units.get("paas-routes.service")),
               "a container Docker restarts on a new address stays unreachable until the next watchdog pass (<= 1 min)"],
              [{"text": "the service failed or was stopped", "confidence": "medium"}],
              [issues.act("systemctl start paas-routes.service", "changes-state", "re-address routes on Docker events")])
    import doors
    r.out[:0] = doors.findings(r.p, r.ctx)


def _damaged(r: Run, st, bk) -> None:
    import serving
    import setaside
    r.out += setaside.findings(r.p, r.ctx) + serving.findings(r.p, r.ctx)


def _notifications(r: Run, st, bk) -> None:
    import unsent
    r.out += unsent.findings(r.p, r.ctx)


def _signatures(r: Run, st, bk) -> None:
    import imagecheck
    r.out += imagecheck.findings(r.p, r.ctx)


def _scan(r: Run, st, bk) -> None:
    import imagescan
    r.out += imagescan.findings(r.p, r.ctx)


def _scaling(r: Run, st, bk) -> None:
    import scaling
    r.out += scaling.findings(r.p, r.ctx)


def _telemetry(r: Run, st, bk) -> None:
    if r.ctx.p.get("otlp_url"):
        import telemetry
        r.out += telemetry.findings(r.p, r.ctx)


def _usage(r: Run, st, bk) -> None:
    if r.ctx.p.get("usage"):
        import usage
        r.out += usage.findings(r.p, r.ctx)


def _egress(r: Run, st, bk) -> None:
    import egress
    r.out += egress.findings(r.p, r.ctx)


def _ports(r: Run, st, bk) -> None:
    import ports
    r.out += ports.findings(r.p, r.ctx)


def _objectives(r: Run, st, bk) -> None:
    import objectives
    r.out += objectives.findings(r.p, r.ctx)


def _asides(r: Run, st, bk) -> None:
    import aside
    r.out += aside.findings(r.p, r.ctx)


CHECKS = [("the apps' files in Git", _unreadable), ("root's own records", _damaged), ("the names of the settings", _settings),
          ("the state repository's commits", _state_repository), ("the Docker guard", _guard),
          ("keys nothing uses", _legacy_key), ("the console broker's access", _broker_access), ("settings in the state tree", _root_home),
          ("the running releases' stored files", _release_integrity), ("the image collection", _image_gc), ("the rules for signed images", _signatures), ("known faults in the images", _scan), ("copies that follow the load", _scaling), ("where some apps may go", _egress), ("the TCP ports of apps", _ports), ("what apps promise their visitors", _objectives), ("what is sent to a collector", _telemetry), ("what the apps used", _usage), ("the image registry", _registry), ("the uploads of CI", _uploads), ("the backups' parts", _backups),
          ("what waits for a person", _attention), ("the scheduled jobs", _jobs), ("point-in-time replaces", _pitr), ("the standby", _standby),
          ("the services", _services), ("CPU limits", _throttle), ("the view from outside", _outside), ("the machine's profile", _machine),
          ("the other disks", _disks), ("the memory limits", _memory), ("the logs", _logs), ("the apps that cannot be started", _down), ("the directories given to apps", _host_dirs), ("the installed release", _release), ("credentials without a service", _orphan_credentials),
          ("the network's findings", _network), ("room for networks", _networks), ("the front door", _front_door), ("the platform's own checks", _asides), ("the notifications", _notifications)]
OF_WHAT_RUNS = (_backups, _jobs, _services, _throttle, _outside, _memory, _down, _host_dirs, _registry)       # nothing does on a fenced server
