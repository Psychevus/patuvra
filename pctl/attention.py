"""What waits for a person: the doctor's findings for states the platform holds on purpose (§18 of the review after
0.24.0: "Is a deployment held? Is a migration unresolved? Is a job outcome uncertain?").

Each of these was recorded where it happened (an event, a ledger entry, a canary's state, a history record) but the
doctor did not name all of them, so an operator who did not watch the events learned of a held canary or a release
command cut off half way only when the next deploy refused to go. Every finding here is read from the record the
platform itself keeps, and names the command that resolves it.

    findings(p, ctx)      evidence kept, held canaries, release commands cut off, migrations that did not do what
                          they declared or were undone by a recovery after they ran
"""
from __future__ import annotations

import contextlib
import json

KEPT_AFTER_S = 600           # a container kept as evidence is named once a GC has had time to try again
CUT_OFF_AFTER_S = 2 * 3600   # a release command still "started" this long after it began was cut off


def evidence_kept_findings(p, ctx, now_: float | None = None) -> list[dict]:
    """E7 (R11-66): containers kept because their outcome is not recorded yet, named after ten minutes."""
    import intel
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
    return [intel.finding("high", f"{len(old)} container(s) kept: what ran in them is not recorded yet",
                          lines + ["the platform keeps a container whose outcome it could not write down (a full disk, "
                                   "an unreadable ledger or journal): removing it would lose the only record of what "
                                   "a migration or a scheduled job did. Teardown and GC try again each time"],
                          actions=[intel.act("pctl doctor", "safe", "check the disk and the state directory first"),
                                   intel.act("sudo pctl reconcile", "changes-state",
                                             "its GC records the outcomes and removes the containers once it can "
                                             "(the reconcile timer runs it too)")],
                          subject="evidence-kept")]


def held_canaries(p, ctx) -> list[dict]:
    """A canary whose retreat the database does not allow keeps its share of traffic and waits (R11-51, R11-67)."""
    import canary
    import intel
    out = []
    for app, env, st in canary.all_running(p, ctx):
        held = st.get("held")
        if not isinstance(held, dict):
            continue
        key = f"{app}/{env}"
        out.append(intel.finding(
            "high", f"{key}: canary {str(st.get('release'))[:12]} is held: the database does not allow a retreat",
            [f"held since {held.get('at')} by {held.get('by')}: {held.get('why')}",
             f"{st.get('weight')} % of the traffic still goes to it; nothing steps it further",
             *[str(c) for c in (held.get("changes") or [])[:3]]],
            [{"text": "The canary's migration changed the schema the previous release ran on", "confidence": "high"}],
            [intel.act(f"pctl canary status {app} {env}", "safe", "what changed"),
             intel.act(f"sudo pctl canary promote {app} {env}", "changes-state", "keep the new release"),
             intel.act(f"sudo pctl canary abort {app} {env} --schema-changed-ok", "destructive",
                       "go back although the previous release did not run on this schema")], subject=key))
    return out


def cut_off_release_commands(p, ctx, now_: float | None = None) -> list[dict]:
    """A release command whose ledger still says "started" long after it began was cut off half way: the deploy of
    that release is held until a person says whether it ran (`pctl release-step`)."""
    import intel
    import jobs
    t = now_ if now_ is not None else p.now()
    out = []
    base = ctx.state / "apps"
    for adir in sorted(base.iterdir()) if base.is_dir() else []:
        for edir in sorted(adir.iterdir()) if adir.is_dir() else []:
            app, env = adir.name, edir.name
            try:
                lines = jobs._lines(p, jobs.ledger_path(ctx, app, env))
            except Exception as e:  # noqa: BLE001 - an unreadable ledger holds every decision: say so
                out.append(intel.finding("high", f"{app}/{env}: the release-command ledger cannot be read",
                                         [str(e)[:200]], [], [intel.act(f"pctl release-step status {app} {env}", "safe",
                                                                        "what is recorded")], subject=f"{app}/{env}"))
                continue
            newest: dict[str, dict] = {}
            for line in lines:
                with contextlib.suppress(ValueError, RecursionError):
                    rec = json.loads(line)
                    if isinstance(rec, dict) and isinstance(rec.get("release"), str):
                        newest[rec["release"]] = rec
            for rid, rec in newest.items():
                if rec.get("phase") != "started":
                    continue
                try:
                    age = t - p.parse_iso(rec.get("ts"))
                except Exception:  # noqa: BLE001 - a start with no readable time is old enough to say
                    age = CUT_OFF_AFTER_S
                if age < CUT_OFF_AFTER_S:
                    continue
                key = f"{app}/{env}"
                out.append(intel.finding(
                    "high", f"{key}: release {rid[:12]}'s release command was cut off: its deploy waits for a person",
                    [f"started {rec.get('ts')}, no outcome recorded since",
                     "whether the command (a migration, as a rule) finished cannot be told from here; the platform "
                     "never runs it a second time by itself"],
                    [{"text": "The host stopped, or pctl was killed, while the command ran", "confidence": "medium"}],
                    [intel.act(f"pctl release-step status {app} {env}", "safe", "what is recorded"),
                     intel.act(f"sudo pctl release-step done {app} {env} --release {rid}", "changes-state",
                               "it completed (you checked the database)"),
                     intel.act(f"sudo pctl release-step rerun {app} {env} --release {rid}", "changes-state",
                               "run it again (it is safe to repeat)")], subject=key))
    return out


def migration_findings(p, ctx) -> list[dict]:
    """The newest record of an environment says its migration contradicted its declaration, or that a recovery undid
    a deploy after its migration ran (R11-67): the code that serves may not match the data."""
    import intel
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
            out.append(intel.finding(
                "high", f"{key}: the serving release's migration did not do what it declared",
                [f"release {str(last.get('release'))[:12]} declared {bad.get('declared')!r}, but:",
                 *[str(c)[:200] for c in (said if isinstance(said, list) else [said])[:3]]],
                [{"text": "The declaration in paas.toml is wrong, or the migration does more than it says",
                  "confidence": "high"}],
                [intel.act(f"pctl releases {app} {env}", "safe", "the record"),
                 intel.act("docs/rollback.md, \"Migration declarations\"", "safe", "what each kind allows")], subject=key))
        if last.get("result") == "failed" and last.get("stage") == "recovery":
            out.append(intel.finding(
                "urgent", f"{key}: a deploy was undone by recovery after its migration ran",
                [f"release {str(last.get('release'))[:12]}: {str(last.get('error') or '')[:200]}",
                 "the release serving now may not run on the database as the migration left it"],
                [{"text": "The host stopped during a deploy, after its release command", "confidence": "high"}],
                [intel.act(f"pctl releases {app} {env}", "safe", "the record"),
                 intel.act(f"pctl explain {app} {env}", "safe", "what to check next")], subject=key))
    return out


def findings(p, ctx) -> list[dict]:
    out: list[dict] = []
    for f in (evidence_kept_findings, held_canaries, cut_off_release_commands, migration_findings):
        try:
            out += f(p, ctx)
        except Exception as e:  # noqa: BLE001 - one unreadable record must not hide the others; it is logged
            with contextlib.suppress(Exception):
                p.log("warn", "doctor: a check of what waits for a person failed", check=f.__name__,
                      error=f"{type(e).__name__}: {str(e)[:200]}")
    return out
