"""Resource history for Bridge: the minutely samples of metrics.db (pctl metrics, paas-metrics.timer) as series.

Gauges (memory, disk, load) are averaged per bucket, with the bucket's peak beside. Counters (CPU time) become rates
between consecutive samples; a counter that went down (a restart, a new release) starts again from there instead of
showing a negative spike. Nothing here writes: the database is opened read-only."""
import os
import shutil
import sqlite3
import time
from pathlib import Path
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees (R11-12)

RANGES = {"1h": (3600, 60), "6h": (6 * 3600, 300), "24h": (86400, 900), "7d": (7 * 86400, 3600),
          "30d": (30 * 86400, 4 * 3600)}
GAUGES = {"host": ("mem_used", "disk_used", "load1"), "app": ("mem",)}


def host_cpu() -> tuple[int, int] | None:
    """(busy, total) jiffies since boot, from /proc/stat. Idle and I/O wait are not busy."""
    try:
        f = [int(x) for x in safefs.read_text(Path("/proc/stat")).splitlines()[0].split()[1:9]]
    except (OSError, ValueError, IndexError):
        return None
    total = sum(f)
    return total - f[3] - f[4], total


def _rate(rows: list[tuple[int, float]], per: float, scale: float = 1.0) -> list[tuple[int, float]]:
    out = []
    for (t0, v0), (t1, v1) in zip(rows, rows[1:]):
        if t1 > t0 and v1 >= v0:
            out.append((t1, (v1 - v0) / (t1 - t0) / per * scale))
    return out


def _ratio(busy: list[tuple[int, float]], total: list[tuple[int, float]]) -> list[tuple[int, float]]:
    tot = dict(total)
    pairs = [(t, b, tot[t]) for t, b in busy if t in tot]
    out = []
    for (t0, b0, a0), (t1, b1, a1) in zip(pairs, pairs[1:]):
        if a1 > a0 and b1 >= b0:
            out.append((t1, 100.0 * (b1 - b0) / (a1 - a0)))
    return out


def _buckets(points: list[tuple[int, float]], start: int, step: int) -> list[list]:
    acc: dict[int, list[float]] = {}
    for t, v in points:
        if t >= start:
            acc.setdefault((t - start) // step, []).append(v)
    return [[start + i * step + step // 2, round(sum(vs) / len(vs), 3), round(max(vs), 3)] for i, vs in sorted(acc.items())]


def series(db: Path, scope: str, rng: str, now: float | None = None) -> dict:
    if rng not in RANGES:
        raise ValueError(f"range must be one of {', '.join(RANGES)}")
    span, step = RANGES[rng]
    end = int(now or time.time())
    start = end - span
    start -= start % step
    rows: dict[str, list[tuple[int, float]]] = {}
    if db.exists():
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            # one sample before the range, so the first rate of the range has a starting point
            for ts, key, value in con.execute("SELECT ts, key, value FROM samples WHERE scope = ? AND ts >= ? ORDER BY ts",
                                              (scope, start - 2 * 60)):
                rows.setdefault(key, []).append((int(ts), float(value)))
        finally:
            con.close()
    kind = "host" if scope == "host" else "app"
    out: dict[str, list] = {}
    for key in GAUGES[kind]:
        if rows.get(key):
            out[key] = _buckets(rows[key], start, step)
    if kind == "host" and rows.get("cpu_busy") and rows.get("cpu_total"):
        out["cpu_pct"] = _buckets(_ratio(rows["cpu_busy"], rows["cpu_total"]), start, step)
    if kind == "app" and rows.get("cpu_usec"):
        out["cpu_cores"] = _buckets(_rate(rows["cpu_usec"], 1e6), start, step)
    first = min((pts[0][0] for pts in rows.values() if pts), default=None)
    return {"scope": scope, "range": rng, "step": step, "start": start, "end": end, "series": out,
            "collecting_since": first, "samples": sum(len(v) for v in rows.values())}


def host_limits() -> dict:
    mem = 0
    try:
        for line in safefs.read_text(Path("/proc/meminfo")).splitlines():
            if line.startswith("MemTotal:"):
                mem = int(line.split()[1]) * 1024
    except OSError:
        pass
    return {"mem_total": mem, "disk_total": shutil.disk_usage("/").total, "cpus": os.cpu_count() or 1}
