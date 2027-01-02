"""What waits for a person: the doctor's findings for states the platform holds on purpose (§18 of the review after
0.24.0: "Is a deployment held? Is a migration unresolved? Is a job outcome uncertain?").

Each of these was recorded where it happened (an event, a ledger entry, a canary's state, a history record) but the
doctor did not name all of them, so an operator who did not watch the events learned of a held canary or a release
command cut off half way only when the next deploy refused to go. Every finding here is read from the record the
platform itself keeps, and names the command that resolves it.

    findings(p, ctx)      an upgrade of the platform cut off, automatic rollbacks held or failed, environments whose
                          data a rollback cannot compare, evidence kept, held canaries, release commands cut off,
                          migrations that did not do what they declared or were undone by a recovery after they ran
"""
from __future__ import annotations

import contextlib
import json
import os

import clock
import issues

UPGRADES = "/var/lib/paas-upgrades"      # root's own: the upgrade's journal is there from its first change to its end
KEPT_AFTER_S = 600           # a container kept as evidence is named once a GC has had time to try again
CUT_OFF_AFTER_S = 2 * 3600   # a release command still "started" this long after it began was cut off


def evidence_kept_findings(p, ctx, now_: float | None = None) -> list[dict]:
    """E7: containers kept because their outcome is not recorded yet, named after ten minutes."""
    cur = p.read_json(ctx.state / p.EVIDENCE_KEPT, {}) or {}
    if not isinstance(cur, dict) or not cur:
        return []
    t = now_ if now_ is not None else p.now()
    old = {}
    for name, it in cur.items():
        if not isinstance(it, dict):
            continue
        with contextlib.suppress(Exception):
            if t - p.parse_iso(it.get("since")) >= KEPT_AFTER_S:
                old[name] = it
    if not old:
        return []
    lines = [f"{n}: {it.get('kind')} of {it.get('app')}/{it.get('env')} release {str(it.get('release'))[:12]}, kept "
             f"since {it.get('since')}" for n, it in sorted(old.items())[:5]]
    return [issues.finding("high", f"{len(old)} container(s) kept: what ran in them is not recorded yet",
                          lines + ["the platform keeps a container whose outcome it could not write down (a full disk, "
                                   "an unreadable ledger or journal): removing it would lose the only record of what "
                                   "a migration or a scheduled job did. Teardown and GC try again each time"],
                          actions=[issues.act("pctl doctor", "safe", "check the disk and the state directory first"),
                                   issues.act("sudo pctl reconcile", "changes-state",
                                             "its GC records the outcomes and removes the containers once it can "
                                             "(the reconcile timer runs it too)")],
                          subject="evidence-kept")]


def held_canaries(p, ctx) -> list[dict]:
    """A canary that waits for a person, at the share of traffic it has: the database does not allow its retreat, or its record was
    lost or damaged, and what was decided last about it is not known."""
    import canary
    out = []
    for app, env, st in canary.all_running(p, ctx):
        held = st.get("held")
        if not isinstance(held, dict):
            continue
        key, lost = f"{app}/{env}", held.get("kind") == "record"
        out.append(issues.finding(
            "high", f"{key}: canary {str(st.get('release'))[:12]} is held: " +
            ("what was decided about it last is not known" if lost else "the database does not allow a retreat"),
            [f"held since {held.get('at')} by {held.get('by')}: {held.get('why')}",
             f"{st.get('weight')} % of the traffic still goes to it; nothing steps it further",
             *[str(c) for c in (held.get("changes") or [])[:3]]],
            [{"text": "The canary's migration changed the schema the previous release ran on", "confidence": "high"} if not lost else
             {"text": "A file of the platform's own was lost, damaged, or put back from an older copy", "confidence": "high"}],
            [issues.act(f"pctl canary status {app} {env}", "safe", "what changed"),
             issues.act(f"sudo pctl canary promote {app} {env}", "changes-state", "keep the new release"),
             issues.act(f"sudo pctl canary abort {app} {env}", "changes-state", "go back; refused when the database does not allow it") if lost else
             issues.act(f"sudo pctl canary abort {app} {env} --schema-changed-ok", "destructive",
                        "go back although the previous release did not run on this schema")], subject=key))
    return out


def cut_off_release_commands(p, ctx, now_: float | None = None) -> list[dict]:
    """A release command whose ledger still says "started" long after it began was cut off half way: the deploy of
    that release is held until a person says whether it ran (`pctl release-step`)."""
    import jobs
    t = now_ if now_ is not None else p.now()
    out = []
    dec = (p.read_json(ctx.state / "last_reconcile.json", {}) or {}).get("decisions")
    wanted = {k: v.get("release") for k, v in dec.items() if isinstance(v, dict)} if isinstance(dec, dict) else {}
    base = ctx.state / "apps"
    for adir in sorted(base.iterdir()) if base.is_dir() else []:
        for edir in sorted(adir.iterdir()) if adir.is_dir() else []:
            app, env = adir.name, edir.name
            try:
                lines = jobs._lines(p, jobs.ledger_path(ctx, app, env))
            except Exception as e:  # noqa: BLE001 - an unreadable ledger holds every decision: say so
                out.append(issues.finding("high", f"{app}/{env}: the release-command ledger cannot be read",
                                         [str(e)[:200]], [], [issues.act(f"pctl release-step status {app} {env}", "safe",
                                                                        "what is recorded")], subject=f"{app}/{env}"))
                continue
            newest: dict[str, dict] = {}
            for line in lines:
                with contextlib.suppress(ValueError, RecursionError):
                    rec = json.loads(line)
                    if isinstance(rec, dict) and isinstance(rec.get("release"), str):
                        newest[rec["release"]] = rec
            for rid, rec in newest.items():
                if rec.get("phase") == jobs.RESTORED and (ctx.active(app, env) or {}).get("release") == rid:
                    out.append(issues.finding(
                        "high", f"{app}/{env}: its data is older than its release command",
                        [f"release {rid[:12]} serves; its release command finished on {rec.get('finished')}",
                         f"{rec.get('what')} was put back on {rec.get('ts')} to its state of {rec.get('data_from')}"],
                        [{"text": "A restore: what the command (a migration, as a rule) did there is gone", "confidence": "high"}],
                        [issues.act(f"sudo pctl release-step rerun {app} {env}", "changes-state", "run the command again now"),
                         issues.act(f"sudo pctl release-step done {app} {env}", "changes-state",
                                   "the restored data has it (you checked the database)")], subject=f"{app}/{env}"))
                    continue
                if rec.get("phase") == "interrupted" and rid == wanted.get(f"{app}/{env}"):       # held at once
                    out.append(issues.finding(
                        "high", f"{app}/{env}: release {rid[:12]} waits: its release command was stopped part way",
                        [f"{jobs.waits_for_person(p, ctx, app, env, rid)}", "the release that serves is untouched; this one starts when you say what the command did"],
                        [{"text": "A deploy that was killed, a reboot, or the command's time or memory limit", "confidence": "medium"}],
                        [issues.act(f"pctl release-step status {app} {env}", "safe", "what is recorded"),
                         issues.act(f"sudo pctl release-step rerun {app} {env} --release {rid[:12]}", "changes-state",
                                   "it did not finish: run it again with the next deploy"),
                         issues.act(f"sudo pctl release-step done {app} {env} --release {rid[:12]}", "changes-state",
                                   "it finished: you checked the database")], subject=f"{app}/{env}"))
                    continue
                if rec.get("phase") != "started":
                    continue
                try:
                    age = t - p.parse_iso(rec.get("ts"))
                except Exception:  # noqa: BLE001 - a start with no readable time is old enough to say
                    age = CUT_OFF_AFTER_S
                if age < CUT_OFF_AFTER_S:
                    continue
                key = f"{app}/{env}"
                out.append(issues.finding(
                    "high", f"{key}: release {rid[:12]}'s release command was cut off: its deploy waits for a person",
                    [f"started {rec.get('ts')}, no outcome recorded since",
                     "whether the command (a migration, as a rule) finished cannot be told from here; the platform "
                     "never runs it a second time by itself"],
                    [{"text": "The host stopped, or pctl was killed, while the command ran", "confidence": "medium"}],
                    [issues.act(f"pctl release-step status {app} {env}", "safe", "what is recorded"),
                     issues.act(f"sudo pctl release-step done {app} {env} --release {rid}", "changes-state",
                               "it completed (you checked the database)"),
                     issues.act(f"sudo pctl release-step rerun {app} {env} --release {rid}", "changes-state",
                               "run it again (it is safe to repeat)")], subject=key))
    return out


def migration_findings(p, ctx) -> list[dict]:
    """The newest record of an environment says its migration contradicted its declaration, or that a recovery undid
    a deploy after its migration ran: the code that serves may not match the data."""
    out = []
    for app, env in p.all_active(ctx):
        hist = ctx.env_dir(app, env) / "history.jsonl"
        try:
            lines = p.tail_lines(hist, limit=256 * 1024, max_lines=50)
        except Exception:  # noqa: BLE001 - a history that cannot be read is the doctor's other findings' to name
            continue
        last = None
        for line in reversed(lines):
            with contextlib.suppress(ValueError, RecursionError):
                rec = json.loads(line)
                if isinstance(rec, dict):
                    last = rec
                    break
        if not last:
            continue
        key = f"{app}/{env}"
        bad = last.get("contradicted")
        if last.get("result") == "active" and isinstance(bad, dict):
            said = bad.get("not_expand") or bad.get("changes") or []
            out.append(issues.finding(
                "high", f"{key}: the serving release's migration did not do what it declared",
                [f"release {str(last.get('release'))[:12]} declared {bad.get('declared')!r}, but:",
                 *[str(c)[:200] for c in (said if isinstance(said, list) else [said])[:3]]],
                [{"text": "The declaration in paas.toml is wrong, or the migration does more than it says",
                  "confidence": "high"}],
                [issues.act(f"pctl releases {app} {env}", "safe", "the record"),
                 issues.act("docs/rollback.md, \"Migration declarations\"", "safe", "what each kind allows")], subject=key))
        if last.get("result") == "failed" and last.get("stage") == "recovery":
            out.append(issues.finding(
                "critical", f"{key}: a deploy was undone by recovery after its migration ran",
                [f"release {str(last.get('release'))[:12]}: {str(last.get('error') or '')[:200]}",
                 "the release serving now may not run on the database as the migration left it"],
                [{"text": "The host stopped during a deploy, after its release command", "confidence": "high"}],
                [issues.act(f"pctl releases {app} {env}", "safe", "the record"),
                 issues.act(f"pctl explain {app} {env}", "safe", "what to check next")], subject=key))
    return out


def unfinished_upgrade(p, ctx) -> list[dict]:
    """An upgrade of the platform that was cut off (host/upgrade.sh): the timers it held do not run, and what is
    installed may be half of each release. Nothing said so (the reassessment's UPG-01). Root's view; Bridge's broker
    does not see that directory. An upgrade that is running holds the lock."""
    import fcntl
    try:
        rec = p.read_json(p.Path(UPGRADES) / "unfinished.json", None)
    except PermissionError:                                            # the broker
        return []
    if not isinstance(rec, dict):
        return []
    fd = os.open(UPGRADES, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return []
    finally:
        os.close(fd)
    if rec.get("phase") == "needs-person":
        return [issues.finding(
            "critical", f"The upgrade to {rec.get('label') or 'another release'} failed, and going back did not work either",
            [f"started {rec.get('started')}, from {rec.get('from_version')}; the configuration from before is {rec.get('copy')}"],
            [], [issues.act(f"the newest log in {UPGRADES}, then: sudo ./install.sh --upgrade", "changes-state",
                           "in the checkout, once its cause is gone (docs/upgrade.md, Recovering from a failed upgrade)")],
            subject="upgrade")]
    return [issues.finding(
        "high", f"The upgrade to {rec.get('label') or 'another release'} was cut off",
        [f"started {rec.get('started')}, from {rec.get('from_version')}; it did not end, neither way. The next boot takes "
         "it up by itself (paas-upgrade-resume.service)",
         *([f"stopped for it and not started again: {', '.join(map(str, rec['timers']))}"] if rec.get("timers") else [])],
        [{"text": "The session or the server ended while it ran", "confidence": "high"}],
        [issues.act("systemctl start paas-upgrade-resume.service", "changes-state",
                   "now: ends it, or goes back to the release that ran before; or sudo ./install.sh --upgrade in the "
                   "checkout (docs/upgrade.md)")],
        subject="upgrade")]


def taken_back(p, ctx) -> list[dict]:
    """The last upgrade did not pass its checks, or was cut off, and the platform went back by itself. Whoever started it
    may have been disconnected by then."""
    try:
        rec = p.read_json(p.Path(UPGRADES) / "taken-back.json", None)
    except PermissionError:                                            # the broker
        return []
    if not isinstance(rec, dict):
        return []
    return [issues.finding(
        "medium", f"The upgrade to {rec.get('label')} was taken back",
        [f"{rec.get('ts')}: {rec.get('reason')}", f"{rec.get('from_version')} runs, with its configuration from before; log: {rec.get('log')}"],
        [], [issues.act("sudo ./install.sh --upgrade", "changes-state", "in the checkout, once the reason is gone")],
        subject="upgrade")]


def stuck_rollbacks(p, ctx, now_: float | None = None) -> list[dict]:
    """The release that serves kept crashing, and the watchdog could not take it back: Docker restarts it, so
    between two crashes its status reads healthy, and nothing else says that the incident goes on."""
    import holds
    t = now_ if now_ is not None else p.now()
    out = []
    for app, env in p.all_active(ctx):
        rec = p.read_json(ctx.env_dir(app, env) / holds.STUCK, None)
        act = ctx.active(app, env) or {}
        if not isinstance(rec, dict) or rec.get("release") != act.get("release"):
            continue                                                   # another release serves since
        try:
            age = t - p.parse_iso(rec.get("ts"))
        except Exception:  # noqa: BLE001 - an attempt with no readable time is recent enough to say
            age = 0
        if age > 24 * 3600:
            continue
        key, rid = f"{app}/{env}", str(rec.get("release"))[:12]
        held = rec.get("outcome") == "held"
        out.append(issues.finding(
            "high", f"{key}: the live release kept crashing and the automatic rollback " +
                    ("waits for you" if held else "failed"),
            [f"release {rid}: {str(rec.get('reason') or '')[:160]}; last tried {rec.get('ts')}",
             str(rec.get("error") or "")[:300]],
            [{"text": "The older release is not known to be safe on the data as it is now" if held else
                      "The older release could not be started or is refused today", "confidence": "high"}],
            [issues.act(f"pctl logs {app} {env} -n 200", "safe", "why it crashes"),
             issues.act(str(rec.get("hint") or f"pctl rollback {app} {env}")[:240], "changes-state"),
             issues.act("fix it in Git and push: a new release deploys as usual", "changes-state")], subject=key))
    return out


def blind_rollbacks(p, ctx) -> list[dict]:
    """Environments whose data the platform cannot compare (SQLite in a volume, a database outside this server): the
    watchdog calls a person instead of going back by itself. Said once, for all of them, while there is
    time to choose, and not in the middle of an incident."""
    seen = blind(p, ctx)
    apps, why = [k for k, _ in seen], seen[0][1] if seen else ""
    if not apps:
        return []
    return [issues.finding(
        "info", f"A crash loop after a deploy will wait for you in {len(apps)} environment(s): their data is not compared",
        [", ".join(apps[:8]) + (" and more" if len(apps) > 8 else ""), f"{apps[0]}: {why}",
         "the watchdog does not put older code on data it cannot compare; a rollback by hand works as always"],
        actions=[issues.act("docs/rollback.md, \"Data the platform cannot see\"", "safe",
                           "[migration] kind = \"none\" for releases that change no data, [data] writes and reads, or recovery = "
                           "\"availability\" or \"integrity\" in [env.NAME] to choose (either ends this note)")],
        subject="rollback-data")]


def blind(p, ctx) -> list[tuple[str, str]]:
    """(app/env, which data) of each of them."""
    import datastate
    import epochs
    out = []
    for app, env in p.all_active(ctx):
        act = ctx.active(app, env) or {}
        spec = p.stored_spec(ctx, app, env, act.get("release", "-"))
        if not spec or p.PREVIEW_RE.match(env) or not act.get("previous") or datastate.declared(spec) != "unknown" or epochs.of(spec) or \
                "recovery" in (spec.get("env_config") or {}) or \
                any((b or {}).get("database") for b in ((spec.get("meta") or {}).get("bindings") or {}).values()):
            continue
        unseen = datastate.unseen_data(spec, [spec])
        if unseen:
            out.append((f"{app}/{env}", unseen[0]))
    return out


def engines(p, ctx) -> list[dict]:
    """A data service runs an older build than this release's catalog has, or its last update went back."""
    import services
    import svcupdate
    old, back = [], []
    for s in services.all_services(ctx):
        if d := svcupdate.behind(services, s):
            old.append((s["name"], f"{s['name']}: {s.get('kind')} {d['from']}, this release has {d['to']}"))
            if isinstance(s.get("update_failed"), dict):
                back.append(f"{s['name']}: the update of {s['update_failed'].get('ts')} went back: {str(s['update_failed'].get('error'))[:200]}")
    if not old:
        return []
    return [issues.finding("medium" if back else "low", f"{len(old)} data service(s) run an engine without its latest fixes",
                          [x for _, x in old[:5]] + back[:3] + ["an upgrade of the platform does not restart a database; its minor "
                                                               "releases carry security and data fixes"],
                          actions=[issues.act(f"sudo pctl service update {old[0][0]}", "safe", "says what it will do; --confirm NAME does it: a "
                                             "backup, a proof in the new version, then a restart of seconds")], subject="engine-versions")]


def data_left_ahead(p, ctx) -> list[dict]:
    import epochs
    return epochs.findings(p, ctx)


def cut_off_services(p, ctx) -> list[dict]:
    """The notes are in root's ledger. Bridge's broker asked for them itself, was refused, and took that for a note it cannot
    read: Bridge said of every data service that its creation and a restore had not ended (0.26 and 0.27 before their release)."""
    import making
    import services
    import svcrestore
    out = []
    for svc in services.all_services(ctx):
        what, subject = f"{svc['kind']}/{svc['name']}", f"service/{svc['name']}"
        if cut := svcrestore.cut_off(ctx, svc["name"]):
            out.append(issues.finding("high", f"{what}: a restore did not end", [cut], [],
                                      [issues.act(f"pctl service restore {svc['name']}", "changes-state", "ends it")], subject=subject))
        if making.unfinished(ctx, "create", svc["name"]) is not None:
            out.append(issues.finding("medium", f"{what}: its creation did not end", ["it was cut off once its data directory was ready"], [],
                                      [issues.act(f"pctl service create {svc['kind']} {svc['name']}", "changes-state", "ends it")], subject=subject))
    return out


def on_trial(p, ctx) -> list[dict]:
    """A name made of the server's address is somebody else's service (install.sh --trial)."""
    import trial
    return trial.findings(p, ctx)


def damaged_records(p, ctx) -> list[dict]:
    """Those in root's own directories; the broker looks at the others itself."""
    import setaside
    return setaside.of_root(p, ctx)


def older_schema(p, ctx) -> list[dict]:
    """A database was put back to a state from before a migration, and the release that went live on the newer one still serves
    (svcrestore keeps which). Compared again each time: gone with the next release, or once the migration has run again. Root's view: the
    broker cannot look into a database. A release whose own command did it is cut_off_release_commands'."""
    import datastate
    import jobs
    import services
    out = []
    for svc in [] if p.in_broker() else services.all_services(ctx):
        rec = svc.get("restored") if isinstance(svc.get("restored"), dict) else {}
        noted = {(x.get("app"), x.get("env"), x.get("release")) for x in rec.get("another_schema") or [] if isinstance(x, dict)}
        for x in datastate.on_another(p, ctx, svc["name"]) if noted else []:
            app, env, rid = x["app"], x["env"], x["release"]
            if (app, env, rid) not in noted or (jobs.step_state(p, ctx, app, env, rid) or {}).get("phase") == jobs.RESTORED:
                continue
            out.append(issues.finding(
                "high", f"{app}/{env}: its database is older than the release that serves",
                [f"release {rid[:12]} went live on another schema than the one that is there: {'; '.join(x['changes'][:2])}",
                 f"{svc['name']} was put back on {rec.get('ts')}"],
                [{"text": "A restore: what was migrated since is not in it", "confidence": "high"}],
                [issues.act(f"sudo pctl restart {app} {env}", "changes-state", "an app that migrates when it starts makes it again"),
                 issues.act(f"pctl rollback {app} {env} --dry-run", "safe", "whether the release before it ran on this schema")], subject=f"{app}/{env}"))
    return out


ROOT_SEES = (unfinished_upgrade, taken_back, data_left_ahead, damaged_records, cut_off_services, older_schema)     # from records in root's own directories, or from a database
FROM_ROOT = "root-findings.json"


def tell_bridge(p, ctx) -> None:
    """What only root sees, left where Bridge's broker reads it (after each reconcile, and hourly): its doctor said nothing
    about these, which reads as "nothing is wrong" (0.26 lab). Written only when it changed."""
    f = ctx.state / FROM_ROOT
    try:
        __import__("standbycare").tell_bridge(p, ctx)
        found = [x for check in ROOT_SEES for x in check(p, ctx)]
        if found != p.read_json(f, []):
            p.write_atomic(f, json.dumps(found))
    except Exception as e:  # noqa: BLE001 - a note for Bridge; the pass it follows is what counts
        p.log("warn", "what only root sees was not left for Bridge", error=f"{type(e).__name__}: {str(e)[:200]}")


def from_root(p, ctx) -> list[dict]:
    left = p.read_json(ctx.state / FROM_ROOT, []) if p.in_broker() else []
    return [f for f in left if isinstance(f, dict) and f.get("title")] if isinstance(left, list) else []


HELD_BUILDS, BUILD_WAITS = "build-waiting.json", 900                   # builder.HELD; seconds


def held_builds(p, ctx, now_: float | None = None) -> list[dict]:
    """Pushes that wait for a build which does not start: the setup failed, or there is no memory or disk for it."""
    rec = p.read_json(ctx.state / HELD_BUILDS, None)
    if not isinstance(rec, dict):
        return []
    import builder
    apps = sorted({str(j.get("app")) + (f" ({j['preview']})" if j.get("preview") else "") for _, j in builder.pending(builder.Paths(ctx))})
    try:
        age = (now_ if now_ is not None else p.now()) - p.parse_iso(rec.get("since"))
    except Exception:  # noqa: BLE001 - a record without a readable time is old enough to say
        age = BUILD_WAITS
    if not apps or 0 <= age < BUILD_WAITS:
        return []
    return [issues.finding(
        "high", "What was pushed is not built: this server cannot start a build", [f"waiting: {', '.join(apps[:8])}", f"since {rec.get('since')}: {rec.get('why')}"], [],
        [issues.act("sudo pctl build setup", "changes-state", "tries it now, and says what is missing") if rec.get("setup") else
         issues.act("pctl build remote", "safe", "how the build machine is now") if builder.buildaway.conf_path(ctx).exists() else
         issues.act("pctl build status", "safe", "what a build needs, and what is free")], subject="builds")]


def servers_away(p, ctx, now_: float | None = None) -> list[dict]:
    """A server of this Bridge that does not answer: whether it is that server or only the way to it is not known here."""
    import servers
    out = []
    for r in servers.known(p, ctx):
        if r.get("failed") and not clock.within(r.get("since"), servers.AWAY, now_ if now_ is not None else p.now()):
            out.append(issues.finding("high", f"The server {r['name']} does not answer", [f"since {r['since']}: {r['failed']}", f"what Bridge shows of it is from {r['at']}" if r.get("at") else "it never answered"],
                                      [], [issues.act(f"pctl servers list {r['name']}", "safe", "asks it now")], subject=f"server/{r['name']}"))
    return out


def findings(p, ctx, missed: list | None = None) -> list[dict]:
    """`missed`: where the doctor collects what could not be checked, as (what, why)."""
    out: list[dict] = []
    for f in (from_root, on_trial, engines, cut_off_services, unfinished_upgrade, taken_back, stuck_rollbacks, blind_rollbacks, data_left_ahead, evidence_kept_findings, held_canaries,
              cut_off_release_commands, older_schema, migration_findings, held_builds, servers_away):
        try:
            out += f(p, ctx)
        except Exception as e:  # noqa: BLE001 - one unreadable record must not hide the others; it is logged, and said
            if missed is not None:
                missed.append((f.__name__.replace("_", " "), f"{type(e).__name__}: {e}"))
            with contextlib.suppress(Exception):
                p.log("warn", "doctor: a check of what waits for a person failed", check=f.__name__,
                      error=f"{type(e).__name__}: {str(e)[:200]}")
    return out
