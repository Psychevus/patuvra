"""The host's minutely samples: where they are kept, root's collection, and what is read from them (A-MODULES,
the first responsibility taken out of pctl.py in 0.25; §13 of the review after 0.24.0).

Root's `pctl metrics collect` (paas-metrics.timer) writes them into root's own directory beside the state tree
(R11-23); the doctor, the capacity forecast, the situation and Bridge's charts read them read-only. The functions
that need the rest of the platform (its errors, its log, the status of the host) take it as `p`, the pctl module,
as every other module here does; nothing here imports pctl.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import os
import shutil
import sqlite3
import stat
import time
import urllib.parse
from pathlib import Path

import safefs

DB = "metrics.db"


LEGACY_MAX = 1 << 30           # the state tree's database of 0.23 and older, copied once (35 days of samples)


IMPORT_SECONDS = 120           # what sqlite may spend taking its samples (a planted file's views are not run)


def db_path(ctx) -> Path:
    """Where the minutely samples are: root's own directory beside the state tree (/var/lib/paas-metrics), which
    root alone writes and the broker reads through its entry (R11-23). Up to 0.23 they were in the state tree."""
    d = getattr(ctx, "metrics_dir", None) or Path(str(ctx.state).rstrip("/") + "-metrics")
    return Path(d) / DB


def open_ro(ctx) -> sqlite3.Connection:
    """The samples' database opened read-only (the doctor, the capacity forecast, the situation, Bridge's charts)."""
    return sqlite3.connect(f"file:{urllib.parse.quote(str(db_path(ctx)))}?mode=ro", uri=True)


def root_db(p, ctx) -> Path:
    """The samples' database, for root's minutely collection. sqlite opens a database by name and follows a link
    there, then makes its journal beside what the link names: up to 0.23 the database was in the state tree, which
    the broker writes, so a link it left at state/metrics.db made root create (or write into an empty) file anywhere,
    every minute (R11-23). Its directory is now root's own, made 0700 with the broker's read entry; a link or anything
    but a directory there is refused. The file is made by root (O_EXCL, no link followed) with the group's read, as
    sqlite would make it 0644 (R11-22); an empty file is an empty database to sqlite. The samples of the old
    database are taken once (import_legacy)."""
    path = db_path(ctx)
    d = path.parent
    with contextlib.suppress(FileExistsError):
        os.mkdir(d, 0o700)
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)   # ELOOP / ENOTDIR: refused
    try:
        st = os.fstat(fd)
        if os.geteuid() == 0 and (st.st_uid != 0 or st.st_mode & 0o022):
            raise p.PctlError(f"{d}: not root's own directory (owner {st.st_uid}, mode {stat.S_IMODE(st.st_mode):o}): "
                            "the samples are not written there")
    finally:
        os.close(fd)
    import brokeraccess
    brokeraccess.ensure_root(d, how="r")
    if not os.path.lexists(path):
        import_legacy(p, ctx, path)
    with contextlib.suppress(FileExistsError):
        os.close(safefs.open_file(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, p._UNTRUSTED_TREES))
    return path


def import_legacy(p, ctx, path: Path) -> int | None:
    """Once, when root's database does not exist yet: the samples of the state tree's database of 0.23 and older.
    The old file is the broker's to change, so it is opened without following a link, taken only when it is a regular
    file with one name and at most LEGACY_MAX bytes, copied into root's directory, and only its samples' four
    typed columns are taken into a new database (its schema, triggers and views are not; sqlite's work on it is
    bounded in time). Then its name is removed from the state tree. Returns the rows taken; None when nothing was."""
    old = Path(ctx.state) / DB
    try:
        fd = safefs.open_file(old, os.O_RDONLY, 0, p._UNTRUSTED_TREES)
    except (FileNotFoundError, NotADirectoryError, safefs.LinkRefused):
        return None
    d = path.parent
    copy, fresh = d / f".{DB}.import", d / f".{DB}.new"
    for leftover in (copy, fresh, Path(str(fresh) + "-journal")):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(leftover)
    rows = None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > LEGACY_MAX:
            p.log("warn", "metrics: the state tree's samples were not taken", path=str(old), bytes=st.st_size,
                links=st.st_nlink)
            return None
        out = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            left = LEGACY_MAX
            while left > 0 and (chunk := os.read(fd, min(1 << 20, left))):
                os.write(out, chunk)
                left -= len(chunk)
        finally:
            os.close(out)
        deadline = time.monotonic() + IMPORT_SECONDS
        con = sqlite3.connect(f"file:{urllib.parse.quote(str(fresh))}", uri=True)
        try:
            con.set_progress_handler(lambda: time.monotonic() > deadline, 10000)
            con.execute("PRAGMA trusted_schema = OFF")
            con.execute("PRAGMA cell_size_check = ON")
            con.execute("CREATE TABLE samples (ts INTEGER, scope TEXT, key TEXT, value REAL)")
            con.execute("CREATE INDEX s_idx ON samples(scope, key, ts)")
            con.execute("ATTACH DATABASE ? AS old", (f"file:{urllib.parse.quote(str(copy))}?mode=ro&immutable=1",))
            kind = con.execute("SELECT type FROM old.sqlite_master WHERE name = 'samples'").fetchone()
            if kind and kind[0] == "table":
                con.execute("INSERT INTO main.samples SELECT ts, scope, key, value FROM old.samples "
                            "WHERE typeof(ts) = 'integer' AND typeof(scope) = 'text' AND typeof(key) = 'text' "
                            "AND typeof(value) IN ('integer', 'real') AND length(scope) <= 256 AND length(key) <= 64 "
                            "AND ts >= ?", (int(p.now()) - 35 * 86400,))
                rows = con.execute("SELECT count(*) FROM main.samples").fetchone()[0]
            con.commit()
            con.execute("DETACH DATABASE old")
        finally:
            con.close()
        os.replace(fresh, path)
    except (sqlite3.Error, OSError) as e:
        p.log("warn", "metrics: the state tree's samples were not taken", path=str(old), error=str(e))
        rows = None
        with contextlib.suppress(FileNotFoundError):
            os.unlink(fresh)
    finally:
        os.close(fd)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(copy)
    with contextlib.suppress(OSError):             # names in the broker's tree: unlinking one never follows a link
        dfd = safefs.open_dir(old.parent, p._UNTRUSTED_TREES)
        try:
            for name in (DB, DB + "-journal"):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(name, dir_fd=dfd)
        finally:
            os.close(dfd)
    return rows


def collect(p, ctx) -> int:
    db = sqlite3.connect(root_db(p, ctx))
    try:                                        # closed on every path, a failed status() included (§14)
        db.execute("CREATE TABLE IF NOT EXISTS samples (ts INTEGER, scope TEXT, key TEXT, value REAL)")
        db.execute("CREATE INDEX IF NOT EXISTS s_idx ON samples(scope, key, ts)")
        ts = int(p.now())
        st = p.status(ctx)
        rows = [(ts, "host", "mem_used", st["host"]["mem_total"] - st["host"]["mem_available"]),
                (ts, "host", "disk_used", shutil.disk_usage("/").used),
                (ts, "host", "load1", st["host"]["load"][0])]
        import metrics as _m
        cpu = _m.host_cpu()
        if cpu:              # cumulative jiffies: Bridge's resource history turns two samples into "% busy"
            rows += [(ts, "host", "cpu_busy", cpu[0]), (ts, "host", "cpu_total", cpu[1])]
        for a in st["apps"]:
            mem = sum(c["memory"] or 0 for c in a["containers"])
            rows.append((ts, f"{a['app']}/{a['env']}", "mem", mem))
            cpus = [c["cpu"] for c in a["containers"] if c.get("cpu")]
            if cpus:     # cumulative counters; doctor turns them into "throttled in N % of busy periods"
                rows.append((ts, f"{a['app']}/{a['env']}", "cpu_periods", sum(c["periods"] for c in cpus)))
                rows.append((ts, f"{a['app']}/{a['env']}", "cpu_throttled", sum(c["throttled"] for c in cpus)))
                rows.append((ts, f"{a['app']}/{a['env']}", "cpu_throttled_usec", sum(c["throttled_usec"] for c in cpus)))
                rows.append((ts, f"{a['app']}/{a['env']}", "cpu_usec", sum(c.get("usage_usec", 0) for c in cpus)))
        db.executemany("INSERT INTO samples VALUES (?,?,?,?)", rows)
        db.execute("DELETE FROM samples WHERE ts < ?", (ts - 35 * 86400,))
        db.commit()
    finally:
        db.close()
    with contextlib.suppress(Exception):        # Valkey's memory and keys for Bridge, which cannot read them (services.py)
        import services as _svc
        _svc.record_valkey_info(p, ctx)
    with contextlib.suppress(Exception):        # and sshd's settings, which need the host keys Bridge cannot see (R11-7)
        import cryptoposture as _cp
        _cp.record_sshd(ctx.state, p.write_atomic, p.now())
    with contextlib.suppress(Exception):        # the counts Bridge's own user may not read for the posture (A-BROKER-UID)
        import cryptoposture as _cp
        import wgaccess as _wg
        _cp.record_host(ctx.state, p.write_atomic, p.now(), _wg.IFACE)
    with contextlib.suppress(Exception):        # and what the broker's own user lacks of its entries, for the doctor
        import brokeraccess as _ba
        if not p.in_broker():
            _ba.record(ctx, p.write_atomic, p.now())
    return len(rows)


def robust_forecast(points: list[tuple[float, float]], limit: float, min_hours: float = 48,
                    reset_drop: float | None = None) -> dict:
    """Growth forecast that a short burst cannot fool. Samples are averaged per hour, the trend is the
    Theil-Sen slope (median of all pairwise hourly slopes, robust to outliers such as a test VM or a
    load test), and nothing is predicted before `min_hours` of history exist. Confidence grows with
    coverage and with how many pairwise slopes agree on growth.
    reset_drop: a fall of more than this share of `limit` below the peak of the 6 hours before is a cleanup
    (a migration's copies deleted): the growth before it says nothing about now, so the trend starts after it."""
    res: dict = {"samples": len(points), "hours_covered": 0.0, "status": "collecting",
                 "days_to_limit": None, "slope_per_day": None, "confidence": None}
    if not points:
        return res
    span_h = (points[-1][0] - points[0][0]) / 3600
    res["hours_covered"] = round(span_h, 1)
    buckets: dict[int, list[float]] = {}
    for ts, v in points:
        buckets.setdefault(int(ts // 3600), []).append(v)
    hourly = sorted((h * 3600.0 + 1800, sum(vs) / len(vs)) for h, vs in buckets.items())
    if reset_drop:
        low = {i for i in range(1, len(hourly)) if max(v for _, v in hourly[max(0, i - 6):i]) - hourly[i][1] > reset_drop * limit}
        cut = 0
        if low:                             # the last cleanup ends at the lowest point of its run of low hours
            end = start = max(low)
            while start - 1 in low:
                start -= 1
            cut = min(range(start, end + 1), key=lambda i: hourly[i][1])
        if cut:
            hourly = hourly[cut:]
            span_h = (hourly[-1][0] - hourly[0][0]) / 3600
            res.update(hours_covered=round(span_h, 1), since_cleanup=dt.datetime.fromtimestamp(hourly[0][0], dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    if span_h < min_hours or len(hourly) < 24:
        return res
    slopes = sorted((v2 - v1) / (t2 - t1) for i, (t1, v1) in enumerate(hourly) for t2, v2 in hourly[i + 1:])
    slope = slopes[len(slopes) // 2]
    agree = sum(s > 0 for s in slopes) / len(slopes)
    recent = sorted(v for _, v in hourly[-6:])
    last = recent[len(recent) // 2]
    res["slope_per_day"] = slope * 86400
    if slope <= 0 or agree < 0.6:
        res["status"] = "stable"
        return res
    res.update(status="growing", days_to_limit=max(0.0, (limit - last) / slope / 86400),
               confidence="high" if agree >= 0.8 and span_h >= 120 else "medium" if agree >= 0.7 else "low")
    return res


def linear_forecast(points: list[tuple[float, float]], limit: float) -> float | None:
    """Days until `limit` given (ts, value) samples; None if flat/decreasing or too few points."""
    if len(points) < 10:
        return None
    n = len(points)
    mx = sum(p[0] for p in points) / n
    my = sum(p[1] for p in points) / n
    var = sum((p[0] - mx) ** 2 for p in points)
    if var == 0:
        return None
    slope = sum((p[0] - mx) * (p[1] - my) for p in points) / var  # per second
    if slope <= 0:
        return None
    last = points[-1][1]
    return max(0.0, (limit - last) / slope / 86400)


def throttle_window(rows: list[tuple[float, str, float]], window: float, now_ts: float) -> dict | None:
    """Throttling over the last `window` seconds from cumulative samples (ts, key, value) with keys
    cpu_periods / cpu_throttled / cpu_throttled_usec. A counter that went down means the container
    restarted: that interval counts from zero. `stalled_pct` is throttled time over the covered span
    (measured on production: 1.5 % with only healthchecks, no visible effect; 6-9 % moved an app's p99 from
    2.5 ms to 57-66 ms)."""
    series: dict[str, list[tuple[float, float]]] = {}
    for t, k, v in sorted(rows):
        if t >= now_ts - window:
            series.setdefault(k, []).append((t, v))
    def delta(k):
        pts = series.get(k) or []
        return sum((b if b < a else b - a) for (_, a), (_, b) in zip(pts, pts[1:]))
    if len(series.get("cpu_periods") or []) < 2:
        return None
    per, thr = delta("cpu_periods"), delta("cpu_throttled")
    pts = series["cpu_periods"]; span = pts[-1][0] - pts[0][0]
    usec = delta("cpu_throttled_usec")
    return {"periods": per, "throttled": thr, "pct": round(100 * thr / per, 1) if per else 0.0, "span_s": span,
            "stalled_pct": round(100 * usec / 1e6 / span, 1) if span > 0 else 0.0}


def throttle_findings(mdb: sqlite3.Connection, apps: list[dict], t_now: float) -> list[dict]:
    """An app that keeps hitting its CPU limit stalls all its requests for the rest of each 100 ms period
    (measured with host/bench-mixed.py: 0.5 CPU, 80 req/s, 20 % of them with 10 ms of work -> stalled
    6-9 % of the time, p99 57-66 ms instead of 2.5 ms). Needs 15 minutes of samples."""
    import intel
    out = []
    for a in apps:
        key = f"{a['app']}/{a['env']}"
        w = throttle_window(mdb.execute("SELECT ts, key, value FROM samples WHERE scope=? AND key IN "
                                        "('cpu_periods','cpu_throttled','cpu_throttled_usec') AND ts > ?",
                                        (key, t_now - 3600)).fetchall(), 3600, t_now)
        if not (w and w["span_s"] >= 900 and w["stalled_pct"] >= 5):
            continue
        lim = next((c["cpu"]["limit_cpus"] for c in a.get("containers") or [] if c.get("cpu")), None)
        hc = next((c["healthcheck"] for c in a.get("containers") or []
                   if (c.get("healthcheck") or {}).get("interpreter")), None)
        obs = [f"{w['throttled']:.0f} of {w['periods']:.0f} busy periods of 100 ms throttled"
               + (f"; limit {lim} CPU" if lim else ""),
               "while throttled, every request of the app waits for the next period: tail latency grows "
               "even for cheap requests (measured here: p99 2.5 ms -> 57 ms at 6 % stalled)"]
        acts = [intel.act(f"raise `cpus` for {a['app']} in its compose file in the desired state, then deploy",
                          "changes-state", "or reduce the CPU work per request")]
        if hc:
            obs.append(f"its healthcheck starts {hc['interpreter']} every {hc['every_s']} s inside the same limit; "
                       "with no traffic that alone measured 1.5 % stalled at 0.5 CPU and 4.7 % at 0.25 CPU")
            acts.insert(0, intel.act(f"give {a['app']} a healthcheck that starts no interpreter, or a longer interval",
                                     "changes-state", "if the app is mostly idle, this is the likely cause"))
        out.append(intel.finding(
            "medium" if w["stalled_pct"] >= 10 else "low",
            f"{key} keeps hitting its CPU limit: stalled {w['stalled_pct']:.0f} % of the last {w['span_s'] / 60:.0f} min",
            obs, [], acts, subject=key))
    return out
