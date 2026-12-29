"""How much disk the build caches of all apps may take together.

A server build keeps one cache per app: a disk image for builds in the VM, a Docker volume for builds in a container
(builder.py). Each is pruned to `build_cache_keep_gb` after its build, and until 0.26 nothing looked at them together:
five apps could hold 60 GB of the disk the databases live on, an app that was deleted kept its cache for ever, and on
one server the caches alone would have filled the disk within a week.

Four rules, in this order; every one removes whole caches, and the cost of a wrong guess is one slower build:

    gone     the app is no longer in the state repository
    unused   the app has not been built for `build_cache_max_days` (30)
    total    all caches together stay under `build_cache_total_gb` (0, the default: a fifth of the disk, at most 40)
    disk     less than a tenth of the disk is free, or less than a build needs (`build_disk_reserve_gb`, 5): the caches
             go until that much is, or none is left

The last two take the cache whose app was built longest ago first. This module only decides, and imports nothing of the
platform; builder.py lists the caches, removes what is chosen, after every build and in the daily `pctl image-gc
--apply`, and holds the build lock while it does, so a cache in use is never taken."""
from __future__ import annotations

import time

GB = 10 ** 9
KEEP_SHARE = 0.75        # of the total cap: what one app's cache is pruned to at most, so that the newest one fits
FREE_SHARE = 0.10        # the disk rule: this much stays free
AUTO_SHARE, AUTO_MAX = 0.20, 40 * GB
MAX_DAYS = 30


def number(p: dict, key: str, default: float) -> float:
    """A setting of platform.toml that must be a number of zero or more; anything else is the default."""
    try:
        v = float(p.get(key, default))
    except (TypeError, ValueError):
        return default
    return v if v >= 0 else default


def cap(p: dict, disk_total: int) -> int:
    """Bytes all caches may take together."""
    said = number(p, "build_cache_total_gb", 0)
    return int(said * GB) if said else min(AUTO_MAX, int(AUTO_SHARE * disk_total)) or AUTO_MAX


def keep_bytes(p: dict, disk_total: int, keep_gb: int) -> int:
    """What one app's cache is pruned to after a build: `build_cache_keep_gb`, or less where the total asks for less."""
    return max(GB, min(keep_gb * GB, int(cap(p, disk_total) * KEEP_SHARE)))


def choose(rows: list[dict], *, apps: set[str] | None, cap: int, now: float, free: int, want_free: int,
           max_days: float = MAX_DAYS) -> list[dict]:
    """Which caches go, each with its rule and the words for it. Pure. `apps` is None when the state repository could
    not be read: then no app counts as gone."""
    gone: list[dict] = []
    left = []
    for c in sorted(rows, key=lambda c: (c["used"], c["app"])):
        days = (now - c["used"]) / 86400
        if apps is not None and c["app"] not in apps:
            gone.append({**c, "rule": "gone", "why": "the app is no longer on this server"})
        elif max_days and days > max_days:
            gone.append({**c, "rule": "unused", "why": f"not built for {int(days)} days"})
        else:
            left.append(c)
    held = sum(c["bytes"] for c in left)
    free += sum(c["bytes"] for c in gone)
    while left and held > cap:
        c = left.pop(0)
        held -= c["bytes"]
        free += c["bytes"]
        gone.append({**c, "rule": "total", "why": f"all build caches together stay under {cap / GB:.0f} GB"})
    while left and free < want_free:
        c = left.pop(0)
        free += c["bytes"]
        gone.append({**c, "rule": "disk", "why": f"less than {want_free / GB:.0f} GB of the disk is free"})
    return gone


def human(p: dict) -> str:
    """`pctl build cache` for a person."""
    gone = {c["name"]: c["why"] for c in p["remove"]}
    lines = [f"build caches: {p['total_bytes'] / GB:.1f} GB of at most {p['cap_bytes'] / GB:.0f} GB, "
             f"{p['disk_free_bytes'] / GB:.0f} GB of the disk free"]
    for c in sorted(p["caches"], key=lambda c: -c["bytes"]):
        when = time.strftime("%Y-%m-%d", time.gmtime(c["used"])) if c["used"] else "never"
        lines.append(f"  {c['app']:<20} {c['bytes'] / GB:6.1f} GB, last built {when}"
                     + (f"; goes: {gone[c['name']]}" if c["name"] in gone else ""))
    lines += [f"  {w}" for w in p["unread"]]
    if p["remove"]:
        lines.append(f"{sum(c['bytes'] for c in p['remove']) / GB:.1f} GB would go after the next build, or now: "
                     "pctl build cache --apply")
    return "\n".join(lines)
