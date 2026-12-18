#!/usr/bin/env python3
"""V-SOAK: the platform over days, with traffic and a deploy every hour, sampled and then judged.

  sudo tools/soak/soak.py run --out /root/soak [--hours 72] [--deploy-every 3600] [--sample-every 300]
                              [--rate 2] [--target hello/production=hello.poc.test ...] [--deploy other/production]
                              [--state-repo /root/state] [--front http://127.0.0.1:8080]
  tools/soak/soak.py judge /root/soak [--hours 72] [--memory-drift 0.05] [--error-budget 0.01] [--warmup 3600]

Only on a disposable machine: the acceptance VM of the release gate, seeded by poc/seed.sh (its apps, its signed
state repository at /root/state). `run` commits to that repository every hour and never asks before it does.

run    sends `--rate` requests a second through the front door, in turn to each target's host, and keeps a line a
       minute of what answered (traffic.jsonl); every `--deploy-every` seconds commits a change to the deployed
       app's paas.toml (its memory limit, alternating, as tests/realistic/timers_live.sh does) and waits for the
       new release to be active, without running pctl itself: the reconcile timer does it (deploys.jsonl); every
       `--sample-every` seconds writes a sample (samples.jsonl): the platform's memory per resident unit and
       container (tools/bench/footprint.py, PSS), the timers' recorded peaks, the open descriptors of each resident
       unit, the size of every record file the platform keeps, the disk, the registry's size and Docker's images.
       It can be stopped and started again on the same directory: it appends.
judge  reads the directory and says whether the run meets V-SOAK (docs/register.md):
         duration  the samples span at least --hours (a shorter run is reported, never counted);
         memory    each resident unit's and the platform's median PSS over the last hour within --memory-drift of
                   its median over the first hour after --warmup (only growth counts); a unit present in fewer
                   than 90 % of the samples (the console's, which stop when Bridge is idle) is listed, not judged;
         records   every record file with a declared bound (RECORDS: the platform's own rotation limits) under it
                   at every sample; a file kept by age (RETAINED: the metrics database's 35 days), its growth
                   over the run projected to that age, under its cap; and no other file below the platform's
                   state that grew by more than 1 MiB over the run (a growing file nobody bounds is a failure);
         requests  failed requests (no answer within 5 s, or 5xx) within --error-budget of all, over the whole
                   run and in its worst hour;
         deploys   every deploy became active.
       One JSON document; exit 0 only when every criterion holds.
"""
from __future__ import annotations

import argparse
import calendar
import fnmatch
import http.client
import json
import os
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
STATE = Path("/var/lib/paas")
TREES = (STATE, Path("/var/lib/paas-ledger"), Path("/var/lib/paas-metrics"), Path("/var/lib/paas-home"),
         Path("/var/log/paas-edge"))
LINE = 64 * 1024                     # one record line, at most, past a bound before the next append rotates
MiB = 1 << 20
# The record files the platform bounds, and their bounds (bytes). From the code: Ctx.event (events.jsonl at 5 MiB,
# one generation kept), pctl.rotate_history's default (a release history, 1,000,000), jobs.py (a job's runs,
# 512,000; the release-command ledger compacts at 4 MiB; its root mirror is read up to MIRROR_MAX), services.py and
# cli.py (backups, drills, imports, 4 MiB), the proxy's access log (16 MiB, 4 kept: pctl.py's Caddy config).
# tests/unit/test_soak.py keeps these in step with the code.
RECORDS = (
    ("/var/lib/paas/events.jsonl", 5 * MiB),
    ("/var/lib/paas/events.jsonl.1", 5 * MiB),
    ("/var/lib/paas/apps/*/*/history.jsonl", 1_000_000),
    ("/var/lib/paas/apps/*/*/release-steps.jsonl", 4 * MiB),
    ("/var/lib/paas/apps/*/*/jobs/*.jsonl", 512_000),
    ("/var/lib/paas/services/*/backups.jsonl", 4 * MiB),
    ("/var/lib/paas/services/*/drills.jsonl", 4 * MiB),
    ("/var/lib/paas/services/*/imports.jsonl", 4 * MiB),
    ("/var/lib/paas-ledger/*/*.jsonl", 256 * MiB),
    ("/var/log/paas-edge/access*.log", 16 * MiB),
)
# Files bounded by age, not size: (path, days kept, the size they may reach then). The judge projects each one's
# growth over the run to that many days. metrics.db keeps 35 days of minutely samples (pctl.metrics_collect).
RETAINED = (("/var/lib/paas-metrics/metrics.db", 35, 1 << 30),)
WATCH_MIN = 256 * 1024               # files smaller than this are not listed in a sample (they cannot grow 1 MiB unseen)


def sh(*cmd: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout)


def append(path: Path, rec: dict) -> None:
    with open(path, "a") as f:
        f.write(json.dumps(rec, separators=(",", ":")) + "\n")


def read_jsonl(path: Path) -> list[dict]:
    out = []
    try:
        with open(path) as f:
            for line in f:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
    except FileNotFoundError:
        pass
    return out


# ----------------------------------------------------------------------------------------------- sampling
def footprint():
    sys.path.insert(0, str(ROOT / "tools" / "bench"))
    import footprint as fp  # noqa: E402 - tools/bench/footprint.py, the gate's own measure
    return fp


def record_sizes(trees=TREES) -> dict[str, int]:
    """Every file of the platform's state of WATCH_MIN or more, and every file RECORDS names whatever its size."""
    out = {}
    for t in trees:
        for dirpath, dirs, files in os.walk(t):
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(dirpath, d))]
            for name in files:
                p = os.path.join(dirpath, name)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if not os.path.isfile(p) or os.path.islink(p):
                    continue
                if st.st_size >= WATCH_MIN or any(fnmatch.fnmatch(p, g) for g, _ in RECORDS) \
                        or any(fnmatch.fnmatch(p, g) for g, _, _ in RETAINED):
                    out[p] = st.st_size
    return out


def fds(pids: list[int]) -> int:
    n = 0
    for pid in pids:
        try:
            n += len(os.listdir(f"/proc/{pid}/fd"))
        except OSError:
            continue
    return n


def sample(t0: float) -> dict:
    fp = footprint()
    s = fp.sample()
    units = fp.resident_units()
    du = shutil.disk_usage("/")
    reg = sh("docker", "exec", "paas-registry", "du", "-sk", "/var/lib/registry")
    if reg.returncode != 0:
        reg = sh("docker", "exec", "poc-registry", "du", "-sk", "/var/lib/registry")
    imgs = sh("docker", "image", "ls", "-a", "-q")
    jd = sh("journalctl", "--disk-usage")
    return {"t": round(time.time() - t0, 1), "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "kb": s["kb"], "units_kb": s["units_kb"], "containers_kb": s["containers_kb"],
            "fds": {u: fds(p) for u, p in units.items()}, "timers": fp.timer_peaks(),
            "records": record_sizes(), "disk_free_gb": round(du.free / 2**30, 2),
            "registry_kib": int(reg.stdout.split()[0]) if reg.returncode == 0 and reg.stdout.split() else None,
            "images": len(imgs.stdout.split()) if imgs.returncode == 0 else None,
            "journal": jd.stdout.strip()[-80:]}


# ----------------------------------------------------------------------------------------------- traffic
class Traffic:
    """Requests through the front door, counted per minute: ok (< 500), 5xx, and no answer within 5 s."""

    def __init__(self, front: str, targets: list[tuple[str, str]], out: Path):
        u = urlsplit(front)
        self.host, self.port = u.hostname or "127.0.0.1", u.port or 80
        self.targets, self.out, self.i = targets, out, 0
        self.minute, self.row = None, None

    def one(self) -> None:
        _, host = self.targets[self.i % len(self.targets)]
        self.i += 1
        t = time.time()
        try:
            c = http.client.HTTPConnection(self.host, self.port, timeout=5)
            c.request("GET", "/", headers={"Host": host, "User-Agent": "patuvra-soak"})
            code = c.getresponse().status
            c.close()
        except (OSError, http.client.HTTPException):
            code = 0
        self.count(host, code, (time.time() - t) * 1000)

    def count(self, host: str, code: int, ms: float) -> None:
        m = int(time.time() // 60)
        if m != self.minute:
            self.flush()
            self.minute, self.row = m, {"minute": m * 60, "ok": 0, "5xx": 0, "none": 0, "ms": [], "by": {}}
        k = "none" if code == 0 else "5xx" if code >= 500 else "ok"
        self.row[k] += 1
        self.row["by"].setdefault(host, {"ok": 0, "5xx": 0, "none": 0})[k] += 1
        self.row["ms"].append(ms)

    def flush(self) -> None:
        if not self.row:
            return
        ms = sorted(self.row.pop("ms"))
        self.row["p95_ms"] = round(ms[int(len(ms) * 0.95) - 1], 1) if ms else None
        append(self.out, self.row)
        self.row = None


# ----------------------------------------------------------------------------------------------- deploys
def active_release(app: str, env: str) -> str:
    try:
        return json.loads((STATE / "apps" / app / env / "active.json").read_text()).get("release", "")
    except (OSError, ValueError):
        return ""


def commit_change(repo: Path, app: str, n: int) -> None:
    """The deployed app's memory limit, alternating: a new release each time, nothing else changed."""
    sh("git", "-C", str(repo), "pull", "-q")
    f = repo / "apps" / app / "paas.toml"
    text = f.read_text()
    mem = f'memory = "{136 if n % 2 else 144}m"'
    lines = text.splitlines()
    if any(l.startswith("memory = ") for l in lines):
        lines = [mem if l.startswith("memory = ") else l for l in lines]
    else:
        lines = [x for l in lines for x in ([l, mem] if l.strip() == "[defaults]" else [l])]
    f.write_text("\n".join(lines) + "\n")
    for cmd in (["commit", "-qam", f"{app}: soak deploy {n}"], ["push", "-q"]):
        r = sh("git", "-C", str(repo), *cmd)
        if r.returncode != 0:
            raise RuntimeError(f"git {cmd[0]}: {(r.stderr or r.stdout).strip()[-200:]}")


# ----------------------------------------------------------------------------------------------- run
def run(a) -> int:
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    targets = [tuple(t.split("=", 1)) for t in a.target]
    app, env = a.deploy.split("/", 1) if a.deploy else (None, None)
    meta = {"started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "hours": a.hours, "rate": a.rate,
            "deploy_every": a.deploy_every, "sample_every": a.sample_every, "targets": targets, "deploy": a.deploy,
            "kernel": os.uname().release, "tree": sh("git", "-C", str(ROOT), "rev-parse", "HEAD").stdout.strip()}
    append(out / "runs.jsonl", meta)
    tr = Traffic(a.front, targets, out / "traffic.jsonl") if targets else None
    t0 = time.time()
    end = t0 + a.hours * 3600
    next_sample, next_deploy = t0, (t0 + a.deploy_every if a.deploy_every and app else float("inf"))
    n = len(read_jsonl(out / "deploys.jsonl"))
    gap = 1 / a.rate if a.rate > 0 else 1.0
    while time.time() < end:
        now = time.time()
        if now >= next_sample:
            append(out / "samples.jsonl", {**sample(t0), "run_started": meta["started"]})
            next_sample = now + a.sample_every
        if now >= next_deploy:
            n += 1
            before, t = active_release(app, env), time.time()
            rec = {"n": n, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "before": before[:12]}
            try:
                commit_change(Path(a.state_repo), app, n)
                while time.time() - t < a.deploy_wait and active_release(app, env) == before:
                    if tr:
                        tr.one()
                    time.sleep(gap)
                after = active_release(app, env)
                rec.update(after=after[:12], active=bool(after and after != before), seconds=round(time.time() - t, 1))
            except (RuntimeError, OSError, subprocess.SubprocessError) as e:
                rec.update(active=False, error=str(e)[:300])
            append(out / "deploys.jsonl", rec)
            next_deploy = time.time() + a.deploy_every
        if tr:
            tr.one()
        time.sleep(gap)
    if tr:
        tr.flush()
    append(out / "samples.jsonl", {**sample(t0), "run_started": meta["started"], "last": True})
    return 0


# ----------------------------------------------------------------------------------------------- judge
def bound_of(path: str) -> int | None:
    for g, b in RECORDS:
        if fnmatch.fnmatch(path, g):
            return b
    return None


def med(xs: list[float]) -> float | None:
    return statistics.median(xs) if xs else None


def judge(d: Path, hours: float = 72, memory_drift: float = 0.05, error_budget: float = 0.01,
          warmup: float = 3600) -> dict:
    samples = read_jsonl(d / "samples.jsonl")
    traffic = read_jsonl(d / "traffic.jsonl")
    deploys = read_jsonl(d / "deploys.jsonl")
    out: dict = {"criteria": {}}
    c = out["criteria"]
    if not samples:
        return {"ok": False, "criteria": {"duration": {"ok": False, "why": "no samples"}}}
    # samples carry the time since their own run started; restarts append, so order by wall-clock time
    ts = [calendar.timegm(time.strptime(s["ts"], "%Y-%m-%dT%H:%M:%SZ")) for s in samples]
    span = (max(ts) - min(ts)) / 3600
    c["duration"] = {"ok": span >= hours, "hours": round(span, 2), "wanted": hours}
    start = min(ts)
    first = [s for s, t in zip(samples, ts) if warmup <= t - start < warmup + 3600]
    last = [s for s, t in zip(samples, ts) if t > max(ts) - 3600]
    mem = {"ok": True, "units": {}, "intermittent": []}
    names = {u for s in samples for u in s.get("units_kb", {})}
    series = {f"unit:{u}": [s.get("units_kb", {}).get(u) for s in samples] for u in names}
    series["platform"] = [s.get("kb", {}).get("platform") for s in samples]
    for k, vals in sorted(series.items()):
        if sum(v is not None for v in vals) < 0.9 * len(samples):
            mem["intermittent"].append(k)
            continue
        pick = lambda rows: [v for v in ((r.get("kb", {}).get("platform") if k == "platform" else  # noqa: E731
                                          r.get("units_kb", {}).get(k[5:])) for r in rows) if v is not None]
        a, b = med(pick(first)), med(pick(last))
        if a is None or b is None or a <= 0:
            mem["units"][k] = {"ok": False, "why": "no samples in the first or the last hour"}
            mem["ok"] = False
            continue
        drift = (b - a) / a
        ok = drift <= memory_drift
        mem["units"][k] = {"ok": ok, "first_kb": round(a), "last_kb": round(b), "drift": round(drift, 4)}
        mem["ok"] &= ok
    c["memory"] = mem
    rec = {"ok": True, "over": [], "unbounded": []}
    sizes: dict[str, list[int]] = {}
    for s in samples:
        for p, n in (s.get("records") or {}).items():
            sizes.setdefault(p, []).append(n)
            b = bound_of(p)
            if b is not None and n > b + LINE and p not in [o["path"] for o in rec["over"]]:
                rec["over"].append({"path": p, "bytes": n, "bound": b, "ts": s["ts"]})
    rec["retained"] = []
    days = max(span / 24, 1 / 24)
    for p, ns in sorted(sizes.items()):
        kept = next(((d_, cap) for g, d_, cap in RETAINED if fnmatch.fnmatch(p, g)), None)
        if kept:
            projected = ns[-1] + max(ns[-1] - ns[0], 0) / days * max(kept[0] - days, 0)
            rec["retained"].append({"path": p, "last": ns[-1], "projected": int(projected), "at_days": kept[0],
                                    "cap": kept[1], "ok": projected <= kept[1]})
        elif bound_of(p) is None and ns[-1] - ns[0] > MiB:
            rec["unbounded"].append({"path": p, "first": ns[0], "last": ns[-1]})
    rec["ok"] = not rec["over"] and not rec["unbounded"] and all(r["ok"] for r in rec["retained"])
    rec["files"] = len(sizes)
    c["records"] = rec
    tot = {k: sum(r.get(k, 0) for r in traffic) for k in ("ok", "5xx", "none")}
    n = sum(tot.values())
    hours_rows: dict[int, dict] = {}
    for r in traffic:
        h = hours_rows.setdefault(int(r["minute"] // 3600), {"ok": 0, "bad": 0})
        h["ok"] += r.get("ok", 0)
        h["bad"] += r.get("5xx", 0) + r.get("none", 0)
    worst = max(((h["bad"] / (h["ok"] + h["bad"]), k) for k, h in hours_rows.items() if h["ok"] + h["bad"]),
                default=(0.0, None))
    rate = (tot["5xx"] + tot["none"]) / n if n else None
    c["requests"] = {"ok": bool(n) and rate <= error_budget and worst[0] <= error_budget, "requests": n,
                     "answered": tot["ok"], "5xx": tot["5xx"], "no_answer": tot["none"],
                     "failed_share": None if rate is None else round(rate, 5),
                     "worst_hour_share": round(worst[0], 5), "budget": error_budget}
    if not n:
        c["requests"]["why"] = "no traffic was recorded"
    c["deploys"] = {"ok": bool(deploys) and all(x.get("active") for x in deploys), "deploys": len(deploys),
                    "failed": [x.get("n") for x in deploys if not x.get("active")],
                    "seconds_p95": (sorted(x["seconds"] for x in deploys if "seconds" in x)[
                        max(int(len(deploys) * 0.95) - 1, 0)] if any("seconds" in x for x in deploys) else None)}
    if not deploys:
        c["deploys"]["why"] = "no deploy was recorded"
    out["ok"] = all(v["ok"] for v in c.values())
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--out", required=True)
    r.add_argument("--hours", type=float, default=72)
    r.add_argument("--rate", type=float, default=2, help="requests a second, over all targets")
    r.add_argument("--target", action="append", default=None, metavar="APP/ENV=HOST")
    r.add_argument("--deploy", default="other/production", metavar="APP/ENV", help="what is deployed every hour; '' for none")
    r.add_argument("--deploy-every", type=float, default=3600)
    r.add_argument("--deploy-wait", type=float, default=600, help="how long a deploy may take to become active")
    r.add_argument("--sample-every", type=float, default=300)
    r.add_argument("--state-repo", default="/root/state")
    r.add_argument("--front", default="http://127.0.0.1:8080")
    j = sub.add_parser("judge")
    j.add_argument("dir")
    j.add_argument("--hours", type=float, default=72)
    j.add_argument("--memory-drift", type=float, default=0.05)
    j.add_argument("--error-budget", type=float, default=0.01)
    j.add_argument("--warmup", type=float, default=3600)
    a = ap.parse_args(argv)
    if a.cmd == "run":
        if a.target is None:
            a.target = ["hello/production=hello.poc.test", "hello/staging=hello-staging.poc.test",
                        "other/production=other.poc.test"]
        return run(a)
    res = judge(Path(a.dir), a.hours, a.memory_drift, a.error_budget, a.warmup)
    print(json.dumps(res, indent=1))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
