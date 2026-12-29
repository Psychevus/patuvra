"""How well the backups are protected, as levels an operator can read off evidence (§9 of the 0.24 review).

Each level is met only on root's own record of something that happened, never on a setting that asks for it:

  1 local                 a backup run stored everything in the last 36 hours (wherever it wrote): the files and every
                          service's databases; a run that left one out is incomplete and does not meet it
  2 remote                ... and it wrote off this server (the target is off-server), or a fresh encrypted copy of
                          the whole repository was delivered elsewhere
  3 retention verified    ... and root, with the backups' own key, tried to delete this month's probe object in the
                          bucket the backups use and was refused (pctl backup verify-lock: the lock exists and covers
                          this month; a lock rule that only asks for retention is not enough)
  4 independently         ... and nothing on this host can lift that lock. On S3 with Object Lock in compliance mode
    immutable             nobody can (s3lock.py), and the level is met. R2's bucket locks can be lifted by a token with
                          admin rights: the one Bridge keeps is checked, but showing that the backups' own key cannot
                          needs an account where a refused change is safe to try, so the level reads "not verified" with
                          that reason, never met by assumption.

Beside the ladder, not on it: whether a restore was proven recently (a restore test or a clean-machine drill that
succeeded in the last 35 days). A backup that was never restored is a hope, whatever its level.
"""
from __future__ import annotations

import datetime as dt

RUN_FRESH_H = 36
RESTORE_FRESH_D = 35
LEVELS = ("local", "remote", "retention-verified", "independent-immutable")
LABELS = {"local": "Local backup", "remote": "Remote backup", "retention-verified": "Remote, retention verified",
          "independent-immutable": "Independently protected, immutable"}


def _age_h(ts, now: dt.datetime) -> float | None:
    try:
        t = dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if t.tzinfo is None:
        return None
    return (now - t).total_seconds() / 3600


def assess(status: dict, prot: dict | None, unlockable: bool | None, now: dt.datetime | None = None) -> dict:
    """status: pctl.backup_status(); prot: integrations.backup_protection() (root's probe for this month's
    repository); unlockable: whether Bridge's Cloudflare token can change the lock rules (None: not checked).
    Returns {"level": highest consecutive level met or None, "label", "levels": [...], "restore": {...}}."""
    now = now or dt.datetime.now(dt.timezone.utc)
    run = status.get("last_run") or {}
    age = _age_h(run.get("ts"), now)
    target = status.get("target") or {}
    offsite = status.get("offsite_copy")
    prot = prot or {}
    rows = []

    ok1 = bool(run.get("ok")) and age is not None and 0 <= age <= RUN_FRESH_H
    rows.append({"id": "local", "met": ok1, "evidence": (
        f"last backup run succeeded {age:.0f} h ago" if ok1 else
        "no backup run recorded" if not run else
        f"the last run was incomplete ({run.get('ts')}), not stored: "
        + ", ".join(str(f.get("part")) for f in run.get("failed") or [] if isinstance(f, dict))[:200]
        if run.get("status") == "partial" else f"the last run failed ({run.get('ts')})" if not run.get("ok") else
        f"the last successful run is older than {RUN_FRESH_H} h ({run.get('ts')})")})

    off = target.get("where") == "off-server"
    ok2 = ok1 and (off or bool(offsite))
    rows.append({"id": "remote", "met": ok2, "evidence": (
        f"the backups write to {target.get('provider')} at {target.get('endpoint')}" if ok1 and off else
        f"a copy of the whole repository was delivered to {offsite.get('where')} at {offsite.get('at')}"
        if ok1 and offsite else
        "the backups stay on this server and no fresh copy was delivered elsewhere" if ok1 else
        "needs a recent successful run first")})

    ok3 = ok2 and off and bool(prot.get("protected")) and unlockable is not True
    rows.append({"id": "retention-verified", "met": ok3, "evidence": (
        "Bridge's Cloudflare token on this host can change the bucket's lock rules: the lock can be lifted from here"
        if unlockable is True else prot.get("detail") or "not verified") if ok2 and off else
        "only a bucket the backups write to can be verified (an off-server copy delivered by an add-on is not)"
        if ok2 else "needs a remote backup first"})

    if not ok3:
        why4, met4 = "needs verified retention first", False
    elif prot.get("immutable"):
        why4, met4 = ("Object Lock in compliance mode: no key can shorten what a version is kept for, the account owner's "
                      "included"), True
    elif unlockable is None:
        why4, met4 = "whether Bridge's Cloudflare token can change the lock rules was not checked", None
    elif unlockable:
        why4, met4 = "Bridge's Cloudflare token can change the bucket's lock rules", False
    else:
        why4, met4 = ("not verified: Bridge's token cannot change the lock rules, but no check shows that the backups' "
                      "own key cannot (it needs a test account where a refused change is safe to try)"), None
    rows.append({"id": "independent-immutable", "met": met4, "evidence": why4})

    level = None
    for r in rows:
        if r["met"] is not True:
            break
        level = r["id"]
    for r in rows:
        r["label"] = LABELS[r["id"]]

    proofs = []
    for kind, rec in (("restore test", status.get("last_restore_test")), ("clean-machine drill", status.get("last_drill"))):
        rec = rec or {}
        a = _age_h(rec.get("ts"), now)
        if rec.get("ok") and a is not None and 0 <= a <= RESTORE_FRESH_D * 24:
            proofs.append(f"{kind} succeeded {a / 24:.0f} d ago")
    restore = {"verified": bool(proofs), "evidence": "; ".join(proofs) or
               f"no restore test or drill succeeded in the last {RESTORE_FRESH_D} days"}
    return {"level": level, "label": LABELS.get(level, "Last backup incomplete" if run.get("status") == "partial" else
                                                "No usable backup"), "levels": rows, "restore": restore}
