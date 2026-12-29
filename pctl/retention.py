"""What a backup repository keeps, for repositories that nothing else limits.

The monthly repositories (RESTIC_EPOCH=monthly) expire as a whole and are never pruned from here. Any other one kept
every snapshot for ever: on the data's own disk that ends as a full disk. Once a week, after a run that stored
everything, snapshots go that none of these rules keeps:

  * everything of the last `backup_keep_days` days (default 8);
  * the newest complete recovery point of each of the last `backup_keep_weeks` weeks and `backup_keep_months` months
    (5 and 12), with every snapshot it names: its databases, files and images go together or stay together;
  * for snapshots from before recovery points: the newest of each kind for those same weeks and months;
  * the newest snapshot of each kind, whatever its age, and whatever is not the platform's.

backup_keep_days = 0 keeps everything. A repository that refuses deletes (append-only, locked) keeps everything too:
that is recorded and shown, and is no failed backup."""
from __future__ import annotations

import datetime as dt
import json

import clock

EVERY_DAYS = 7


def _when(ts) -> dt.datetime:
    t = dt.datetime.fromisoformat(str(ts))
    return t.astimezone(dt.timezone.utc) if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def kind(snap: dict) -> str | None:
    """What a snapshot is, or None for one that is not the platform's."""
    tags = snap.get("tags") or []
    if "paas" in tags:
        return "files"
    if "paas-images" in tags or "recovery-point" in tags:
        return "images" if "paas-images" in tags else "point"
    if any(str(t).startswith("svc:") for t in tags):
        return "service " + " ".join(sorted(str(x) for x in snap.get("paths") or []))
    return None


def _buckets(times: list[tuple[dt.datetime, object]], now: dt.datetime, weeks: int, months: int) -> set:
    """The newest of each of the last `weeks` weeks and `months` months that have one."""
    keep = set()
    for key, n in ((lambda t: t.isocalendar()[:2], weeks), (lambda t: (t.year, t.month), months)):
        seen: list = []
        for t, x in sorted(times, key=lambda i: i[0], reverse=True):
            if t <= now and key(t) not in seen:
                seen.append(key(t))
                if len(seen) > n:
                    break
                keep.add(x)
    return keep


def unwanted(snaps: list[dict], points: list[dict], now: dt.datetime, days: int, weeks: int, months: int) -> list[str]:
    """The ids of the snapshots no rule keeps (pure: the test's 400 nights run through this)."""
    import recovery
    if days <= 0:
        return []
    young = now - dt.timedelta(days=days)
    keep = {s["id"] for s in snaps if kind(s) is None or _when(s["time"]) >= young}
    whole = [pt for pt in points if pt.get("status") == "complete"]
    chosen = _buckets([(_when(pt["ts"]), pt["id"]) for pt in whole], now, weeks, months)
    named: set[str] = set()
    for pt in points:
        named |= recovery.snapshots_of(pt)
    for pt in whole:
        if pt["id"] in chosen:
            keep |= recovery.snapshots_of(pt)
    groups: dict[str, list] = {}
    for s in snaps:
        if (k := kind(s)) is not None:
            groups.setdefault(k, []).append(s)
    for group in groups.values():
        keep.add(max(group, key=lambda s: _when(s["time"]))["id"])
        keep |= _buckets([(_when(s["time"]), s["id"]) for s in group if s["id"] not in named], now, weeks, months)
    return sorted(s["id"] for s in snaps if s["id"] not in keep)


def after_run(p, ctx, env: dict) -> dict:
    """Once a week, after a complete run. {"retention": {...}} for the run's answer, or {}."""
    import recovery
    conf = [int(ctx.p.get(k, d)) for k, d in (("backup_keep_days", 8), ("backup_keep_weeks", 5), ("backup_keep_months", 12))]
    if env.get("RESTIC_EPOCH") == "monthly" or conf[0] <= 0:
        return {}
    if why := clock.doubt(p, ctx):
        return {"retention": {"skipped": why}}
    last = p.backup_record(ctx).get("retention") or {}
    age = clock.age_h(last.get("ts"), p.now()) if last.get("ts") else None
    if age is not None and age < (EVERY_DAYS - 0.5) * 24:
        return {}
    if (p.backup_record(ctx).get("verify") or {}).get("ok") is False:
        return {}                                    # the newest copies are in doubt: nothing older goes now
    try:
        r = p.run(["restic", "snapshots", "--json", "--no-lock"], env=env, timeout=600)
        snaps = json.loads(r.stdout or "[]")
        go = unwanted(snaps, recovery.points(p, ctx), dt.datetime.now(dt.timezone.utc), *conf)
        if go:
            for i in range(0, len(go), 100):
                p.run(["restic", "forget", *go[i:i + 100]], env=env, timeout=3600)
            p.run(["restic", "prune"], env=env, timeout=4 * 3600)
        rec = {"ok": True, "removed": len(go), "kept": len(snaps) - len(go)}
    except Exception as e:  # noqa: BLE001 - the backup itself is whole; what it keeps is said in its status
        rec = {"ok": False, "error": p.redact(str(e))[-300:]}
    p.backup_note(ctx, "retention", **rec)
    ctx.event("backup.retention", **rec)
    return {"retention": rec}
