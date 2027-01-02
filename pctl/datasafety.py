"""Is the data of this server safe? One answer for every surface that is asked.

Until 0.25 the doctor, Situation, Recovery and readiness each judged the same records (OPX-13 of the reassessment). On a server
that never had a backup the doctor said "Backups are not configured", Situation and Recovery "the backups exist only on this
server": whoever read those believed in a local copy that did not exist, and nothing was ever told about it.

    judge(bk, data)      from backup_status()'s facts and what there is to lose -> {"level", "safe", "severity", "title", "said",
                         "why", "next", "proven", "proven_days"}
    data(p, ctx)         {"databases", "volumes"}: what this server holds that exists nowhere else

`level`, from the worst: none (no backup is configured), never (none was ever complete), local (all of them are on this
server), keys (they left it, and what opens them did not), unproven (nothing was restored from them yet), proven.
"""
from __future__ import annotations

import contextlib
import datetime as dt

LEVELS = ("none", "never", "local", "keys", "unproven", "proven")
SAFE = ("unproven", "proven")


def data(p, ctx) -> dict:
    """What there is to lose: databases of the platform, and volumes a live release writes to."""
    import backuprun
    import services
    out = {"databases": 0, "volumes": 0, "unread": []}
    for k, count in (("databases", lambda: sum(1 for s in services.all_services(ctx) if s.get("kind") != "valkey")),    # a cache; a store of buckets is data
                     ("volumes", lambda: len(backuprun.volumes(p, ctx)) + sum(len(v) for v in backuprun.not_backed_up(p, ctx).values()))):
        try:
            out[k] = count()
        except Exception as e:  # noqa: BLE001 - not known is not "none": judge() says so
            out["unread"].append(k)
            p.log("warn", f"the {k} of this server could not be counted", error=str(e)[:200])
    return out


def _proof(bk: dict) -> str | None:
    """When something was last restored from these backups and was right."""
    out = []
    for k in ("proof", "last_drill", "last_restore_test"):
        r = bk.get(k)
        if k == "proof" and not (isinstance(r, dict) and r.get("proved")):
            continue                  # a weekly run that skipped everything, or found nothing due, restored nothing
        if isinstance(r, dict) and r.get("ts") and r.get("ok", not r.get("failed")):
            out.append(str(r["ts"]))
    return max(out, default=None)


def holds(d: dict | None) -> str:
    d = d or {}
    parts = [f"{d[k]} {one if d[k] == 1 else many}" for k, one, many in
             (("databases", "database", "databases"), ("volumes", "volume of an app", "volumes of apps")) if d.get(k)]
    return " and ".join(parts)


def judge(bk: dict, d: dict | None = None, now: float | None = None) -> dict:
    target, copy = bk.get("target") or {}, bk.get("offsite_copy")
    away = target.get("where") == "off-server" or bool(copy)
    complete, proven = bk.get("last_complete"), _proof(bk)
    held, unread = holds(d), " and ".join((d or {}).get("unread") or [])
    days = None
    if proven:
        with contextlib.suppress(ValueError):
            t = dt.datetime.fromisoformat(proven.replace("Z", "+00:00")).timestamp()
            days = max(0, int(((now if now is not None else dt.datetime.now(dt.timezone.utc).timestamp()) - t) // 86400))
    level = ("none" if not bk.get("configured") else "never" if not complete and not copy else "local" if not away else
             "keys" if not (bk.get("keys_escrowed") or copy) else "proven" if proven else "unproven")
    was = bk.get("inherited") if level == "never" and isinstance(bk.get("inherited"), dict) else None
    theirs = f"the newest backup is of {was['from']}, which this server took over from: " + str(
        (was.get("run") or {}).get("ts") or "none that is known") if was else ""
    said = {"none": "No: no backup is configured, and none was ever made",
            "never": f"No: this server has made none of its own yet; {theirs}" if was else "No: backups are configured, and none was complete yet",
            "local": "Not if this server is lost: the backups exist only on this server",
            "keys": "Not if this server is lost: the keys that open the backups are only on this server",
            "unproven": "Yes, as far as anybody has looked: the backups and what opens them are off this server; nothing was restored from them yet",
            "proven": "Yes: the backups and what opens them are off this server, last restored as a test "
                      + ("today" if days == 0 else f"{days} day{'' if days == 1 else 's'} ago" if days is not None else f"on {proven}")}[level]
    title = {"none": "Backups are not configured", "never": "No backup of this server's own since it took over" if was else "No successful backup recorded", "local": "Backups never leave this host",
             "keys": "The keys that unlock the backups exist only on this host", "unproven": "No restore has been tested yet", "proven": ""}[level]
    severity = {"none": "high" if held or unread else "medium", "never": "high" if was else "medium", "local": "medium", "keys": "medium", "unproven": "low"}.get(level)
    why = [x for x in (theirs, f"this server holds {held}, and nowhere else is a copy" + (" of what was written since" if was else "") if held and level in ("none", "never") else
                       f"this server holds {held}" if held and level == "local" else "",
                       f"the {unread} of this server could not be read" if unread and level in ("none", "never", "local") else "") if x]
    return {"level": level, "safe": level in SAFE, "severity": severity, "title": title, "said": said, "why": why,
            "proven": proven, "proven_days": days, "data": d or {}}
