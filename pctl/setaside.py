"""A record of root's own that cannot be read is put aside, once, and the platform goes on.

Root's record of the backups was read strictly: torn (a power cut on an older release's file, a full disk, an edit by
hand), it ended every later backup run in a traceback after the snapshots were made. Nothing was recorded any more, and the
doctor said to run a backup. What such a record holds can be made again, so the damaged file is kept beside it under
another name for whoever wants to look, the next write starts a new one, and the doctor says so until the file is gone.

Only for records whose loss is an inconvenience. What decides about data or about a release (the image record, an epoch,
the ledger of release commands) stays strict: those readers stop, or keep everything, until a person has looked.

    load(p, ctx, path, limit)   the record; {} when there is none, or when it was just put aside
    away(p, ctx, path, why)     puts one aside (the samples' database, samples.collect)
    findings(p, ctx)            the doctor's words for what lies aside, and for what only a person can put back
"""
from __future__ import annotations

import os
from pathlib import Path

import safefs
import samples

SUFFIX = ".damaged"
LOST = {"backup-status.json": "what it said about the last run, the checks, the drills and the recovery kit; the next backup and "
                              "proof say it again, and a kit that is no longer known has to be confirmed or made again",
        samples.DB: "the minutely samples of the last 35 days: the charts and the forecasts start again from here",
        "active.json": "which release was served; nothing ran, and nothing else named one: a deploy writes it again",
        "canary.json": "what was decided about a release that was tried on a share of the visitors. When the front door still sent it "
                       "that share, it goes on and waits for a person (pctl canary status); otherwise the release before it serves "
                       "alone, and a deploy tries it again"}


def load(p, ctx, path: Path, limit: int) -> dict:
    try:
        rec = safefs.load_json(path, limit)
        if isinstance(rec, dict):
            return rec
        why = f"it holds a {type(rec).__name__}, not a record"
    except FileNotFoundError:
        return {}
    except (ValueError, safefs.Unreadable) as e:
        why = str(e)
    away(p, ctx, path, why)
    return {}


def away(p, ctx, path: Path, why: str) -> None:
    aside = path.with_name(path.name + SUFFIX)
    os.replace(path, aside)                          # over an older one: the doctor has been naming that since
    ctx.event("record.damaged", record=path.name, error=p.redact(why)[:200], kept=str(aside))


def _persons(ctx) -> list[tuple[Path, str, str]]:
    """(file, what it means that it cannot be read, how to begin again without it): what a person set up, which nothing here
    can make again. The readers let nobody in, or stop; none writes a new one over it."""
    import users
    import vault
    import weblogin
    import wgaccess
    return [(users.STATE, "Nobody can sign in at the web address: the list of accounts cannot be read", "pctl access web setup"),
            (weblogin.STATE, "The web sign-in is off: its settings cannot be read", "pctl access web setup"),
            (wgaccess.STATE, "Private access cannot be changed: its list of devices cannot be read", "pctl access enable"),
            (vault.CONF, "The off-site vault does not run: its settings cannot be read", "pctl vault status"),
            (ctx.state / "vault" / "state.json", "The off-site vault does not run: its record of what it sent cannot be read", "pctl vault status")]


def findings(p, ctx) -> list[dict]:
    import issues
    out = []
    for f, title, anew in _persons(ctx):
        try:
            safefs.record(f)
        except safefs.Damaged as e:
            out.append(issues.finding(
                "high", title, [str(e), "/var/lib/paas-upgrades keeps /etc/paas as it was before each upgrade, the recovery kit as it was then; "
                                        "the nightly backup has the state tree"],
                [{"text": "Power was lost or the disk was full while an older release wrote it, or it was changed by hand", "confidence": "medium"}],
                [issues.act(f"mv {f} {f}.old", "changes-state", "then put a copy back"),
                 issues.act(anew, "changes-state", "without a copy: begins again")], subject="platform"))
        except (OSError, ValueError):          # not for this user to read (the broker): root's doctor says it
            pass
    out += _put_aside(p, [*samples.db_path(ctx).parent.glob("*" + SUFFIX), *ctx.state.glob("apps/*/*/*" + SUFFIX)])
    return out if p.in_broker() else out + of_root(p, ctx)


def of_root(p, ctx) -> list[dict]:
    """In root's own directory, which the broker may not even list: it is told (attention.tell_bridge)."""
    import issues
    import jobs
    import rehearse
    ledger, out = jobs.mirror_dir(ctx), []
    for f in sorted(ledger.glob("*/*.rehearsed.json")):
        app, env = f.parent.name, f.name[:-len(".rehearsed.json")]
        if rehearse.lost(ctx, app, env):
            out.append(issues.finding(
                "medium", f"What was tried on copies cannot be read: {app}/{env}", [str(f), "it may have said that a way back does not work, so each one "
                                                                                       "waits for a person until this is settled"], [],
                [issues.act(f"rm {f}", "changes-state", "forgets what was tried"),
                 issues.act(f"pctl rehearse {app} {env}", "safe", "tries it again, on copies")], subject=f"{app}/{env}"))
    return out + _put_aside(p, [*ledger.glob("*" + SUFFIX), *ledger.glob("*/*" + SUFFIX)])


def _put_aside(p, files: list) -> list[dict]:
    import issues
    out = []
    for f in sorted(files):
        name = f.name[:-len(SUFFIX)]
        out.append(issues.finding(
            "medium", f"A record of root's was damaged and put aside: {name}",
            [f"since {p.iso(f.lstat().st_ctime)}", f"lost: {LOST.get(name, 'what it said')}", f"the damaged file: {f}"],
            [{"text": "Power was lost or the disk was full while an older release wrote it, or it was changed by hand", "confidence": "medium"}],
            [issues.act(f"rm {f}", "changes-state", "once nobody needs to look at it: this finding ends with it")], subject="platform"))
    return out
