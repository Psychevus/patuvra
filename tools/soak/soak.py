#!/usr/bin/env python3
"""V-SOAK: the platform over days, with traffic and a deploy every hour, sampled and then judged.

  sudo tools/soak/soak.py run --out /root/soak [--hours 72] [--deploy-every 3600] [--sample-every 300]
                              [--rate 2] [--target hello/production=hello.poc.test ...] [--deploy other/production]
                              [--state-repo /root/state] [--front http://127.0.0.1:8080]
  tools/soak/soak.py status /root/soak [--hours 72]        how far it is, and what would fail it already
  tools/soak/soak.py judge /root/soak [--hours 72] [--memory-drift 0.05] [--error-budget 0.01] [--warmup 3600] [--write]

Only on a disposable machine: the acceptance VM of the release gate, seeded by poc/seed.sh (its apps, its signed
state repository at /root/state). `run` commits to that repository every hour and never asks before it does.

run    sends `--rate` requests a second through the front door, in turn to each target's host, and keeps a line a
       minute of what answered (traffic.jsonl); every `--deploy-every` seconds commits a change to the deployed
       app's paas.toml (its memory limit, alternating, as tests/realistic/timers_live.sh does) and waits for the
       new release to be active, without running pctl itself: the reconcile timer does it (deploys.jsonl); every
       `--sample-every` seconds writes a sample (samples.jsonl): the platform's memory per resident unit and
       container (tools/bench/footprint.py, PSS), the timers' recorded peaks, the open descriptors of each resident
       unit, how often systemd started each again, which units failed, the kernel's count of memory kills, the size
       of every record file the platform keeps, the disk, the registry's size and Docker's images; once an hour what
       the doctor says.
       Each line is on the disk before the next thing is done and carries the hash of the line before it. Stopped or
       killed, it is started again with the same words: when no more than three samples are missing it goes on and ends
       when --hours are full; after a longer hole, or a restart of the machine, the hours begin anew.
judge  reads the directory and says whether the run meets V-SOAK (docs/register.md). Every line counts for every
       criterion, those of an earlier stretch too; only duration and memory look at the longest stretch without a hole.
         log       no line is missing, changed or torn in the middle;
         host      a machine of its own, not a container on another one's kernel;
         candidate one release from the first sample to the last, made of the files of one tree: its digest is the one the
                   release gate seals (tools/release/evidence.py), so the evidence of a release says whether this was it;
         duration  the longest stretch without a hole is at least --hours, by the clock that counts since the machine
                   started: a clock that was set forward adds nothing (a shorter run is reported, never counted);
         memory    each resident unit's and the platform's median PSS over the last hour within --memory-drift of
                   its median over the first hour after --warmup (only growth counts); a unit present in fewer
                   than 90 % of the samples (the console's, which stop when Bridge is idle) is listed, not judged;
         health    no unit failed, none was started again by systemd (a leak that ends in a kill would show as no
                   growth), the kernel killed nothing for its memory, no unit's open files grew by more than half and 20,
                   and the doctor names nothing high or critical at the end that it did not name at the beginning;
         records   every record file with a declared bound (RECORDS: the platform's own rotation limits) under it
                   at every sample; a file kept by age (RETAINED: the metrics database's 35 days), its growth
                   over the run projected to that age, under its cap; and no other file below the platform's
                   state that grew by more than 1 MiB over the run (a growing file nobody bounds is a failure);
         requests  failed requests (no answer within 5 s, or 5xx) within --error-budget of all, over the whole
                   run and in its worst hour, and at least 95 % of those that were due were sent;
         deploys   every deploy became active, and nine of ten that were due were made.
       One JSON document; exit 0 only when every criterion holds. --write keeps it as verdict.json with the hash of each file.
"""
from __future__ import annotations

import argparse
import calendar
import contextlib
import fnmatch
import hashlib
import http.client
import json
import os
import shutil
import statistics
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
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
# growth over the run to that many days. metrics.db keeps 35 days of minutely samples (samples.collect).
RETAINED = (("/var/lib/paas-metrics/metrics.db", 35, 1 << 30),)
HOLE = 3                             # so many samples may be missing in one stretch
CONTAINERS = ("docker", "podman", "lxc", "lxc-libvirt", "systemd-nspawn", "openvz", "container-other", "wsl", "proot", "pouch", "rkt")     # systemd-detect-virt
LOGS = ("runs.jsonl", "samples.jsonl", "traffic.jsonl", "deploys.jsonl")
WATCH_MIN = 256 * 1024               # files smaller than this are not listed in a sample (they cannot grow 1 MiB unseen)


def sh(*cmd: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout)


def utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def up() -> float:
    """Seconds since this machine started, asleep or not; nobody can set it."""
    return round(time.clock_gettime(time.CLOCK_BOOTTIME), 1)


def digest(line: bytes) -> str:
    return hashlib.sha256(line).hexdigest()[:16]


class Log:
    """Lines that stay: each is on the disk before the next thing is done, and names the one before it."""

    def __init__(self, path: Path) -> None:
        self.path, self.lock = path, threading.Lock()
        data = path.read_bytes() if path.exists() else b""
        whole = data[:data.rfind(b"\n") + 1]
        if whole != data:                          # the power went in the middle of the last one
            os.truncate(path, len(whole))
        self.prev = digest(whole.splitlines()[-1]) if whole else ""

    def write(self, rec: dict) -> None:
        with self.lock:
            line = json.dumps({"prev": self.prev, **rec}, separators=(",", ":")).encode()
            with open(self.path, "ab") as f:
                f.write(line + b"\n")
                f.flush()
                os.fsync(f.fileno())
            self.prev = digest(line)


def broken(path: Path) -> str | None:
    """What is wrong with one log as a record; None: every line is there and as it was written."""
    prev = ""
    data = path.read_bytes() if path.exists() else b""
    for n, line in enumerate(data.splitlines(), 1):
        try:
            said = json.loads(line).get("prev")
        except (ValueError, AttributeError):
            return f"line {n} is torn"
        if said != prev:
            return f"line {n} does not follow the one before it" if said is not None else f"line {n} was written by a tool that kept no chain"
        prev = digest(line)
    return None if data.endswith(b"\n") or not data else "the last line is torn"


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


def units_now() -> dict:
    """What systemd says of the platform's units: which failed, and how often it started each again."""
    names = sh("systemctl", "list-units", "--all", "--plain", "--no-legend", "--type=service", "paas-*").stdout.split("\n")
    names = [n.split()[0] for n in names if n.split() and not n.startswith("paas-soak")]
    out: dict = {"failed": [], "restarts": {}}
    if not names:
        return out
    for block in sh("systemctl", "show", "-p", "Id,ActiveState,NRestarts", *names).stdout.split("\n\n"):
        u = dict(x.partition("=")[::2] for x in block.splitlines())
        if u.get("ActiveState") == "failed":
            out["failed"].append(u["Id"])
        if (u.get("NRestarts") or "0") != "0":
            out["restarts"][u["Id"]] = int(u["NRestarts"])
    return out


def memory_kills() -> int:
    """The kernel's own count since it started: of the whole machine. In a container it counts what happens outside it too, so a kill in the
    record of such a run is looked up in the journal before it is held against the platform (docs/soak.md)."""
    with open("/proc/vmstat") as f:
        return next((int(x.split()[1]) for x in f if x.startswith("oom_kill ")), 0)


def doctor_says() -> list[str] | None:
    """The titles of what the doctor calls high or critical; None: no answer."""
    r = sh("pctl", "doctor", "--json", timeout=300)
    try:
        d = json.loads(r.stdout)
    except ValueError:
        return None
    return sorted({f["title"] for f in (d.get("findings") if isinstance(d, dict) else d) or [] if f.get("severity") in ("high", "critical")})


def release() -> str:
    """The installed release: its directory's name has the version and the hash of its MANIFEST."""
    for lib in Path("/usr/local/lib").glob("*/current"):
        return os.path.basename(os.readlink(lib))
    return ""


def strange() -> list[str]:
    """The installed files that are not those of the tree this tool belongs to: then its digest says nothing of what runs."""
    out = []
    for lib in Path("/usr/local/lib").glob("*/current"):
        for line in (lib / "MANIFEST").read_text().splitlines():
            want, name = line.split("  ", 1)
            f = ROOT / name
            if not f.is_file() or hashlib.sha256(f.read_bytes()).hexdigest() != want:
                out.append(name)
    return out


def tree_digest() -> str:
    sys.path.insert(0, str(ROOT / "tools" / "release"))
    import evidence  # noqa: E402 - the gate's own
    return evidence.digest(ROOT)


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
    return {"t": round(up() - t0, 1), "ts": utc(), "up": up(), "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "release": release(), **units_now(), "memory_kills": memory_kills(),
            "kb": s["kb"], "units_kb": s["units_kb"], "containers_kb": s["containers_kb"],
            "fds": {u: fds(p) for u, p in units.items()}, "timers": fp.timer_peaks(),
            "records": record_sizes(), "disk_free_gb": round(du.free / 2**30, 2),
            "registry_kib": int(reg.stdout.split()[0]) if reg.returncode == 0 and reg.stdout.split() else None,
            "images": len(imgs.stdout.split()) if imgs.returncode == 0 else None,
            "journal": jd.stdout.strip()[-80:]}


# ----------------------------------------------------------------------------------------------- traffic
class Traffic:
    """Requests through the front door at their own pace, whatever else goes on, counted per minute: ok (< 500), 5xx, no answer within 5 s."""

    def __init__(self, front: str, targets: list[tuple[str, str]], log: Log, rate: float = 2):
        u = urlsplit(front)
        self.host, self.port = u.hostname or "127.0.0.1", u.port or 80
        self.targets, self.log, self.rate, self.i = targets, log, rate, 0
        self.minute, self.row, self.lock = None, None, threading.Lock()
        self.end = threading.Event()

    def start(self) -> None:
        self.thread = threading.Thread(target=self.go, daemon=True)
        self.thread.start()

    def go(self) -> None:
        with ThreadPoolExecutor(32) as pool:       # one that hangs keeps none of the others waiting
            due = time.monotonic()
            while not self.end.is_set():
                pool.submit(self.one)
                due += 1 / self.rate
                self.end.wait(max(0, due - time.monotonic()))

    def stop(self) -> None:
        self.end.set()
        self.thread.join(30)
        self.flush()

    def one(self) -> None:
        with self.lock:
            _, host = self.targets[self.i % len(self.targets)]
            self.i += 1
        t = time.monotonic()
        try:
            c = http.client.HTTPConnection(self.host, self.port, timeout=5)
            with contextlib.closing(c):
                c.request("GET", "/", headers={"Host": host, "User-Agent": "patuvra-soak"})
                code = c.getresponse().status
        except (OSError, http.client.HTTPException):
            code = 0
        self.count(host, code, (time.monotonic() - t) * 1000)

    def count(self, host: str, code: int, ms: float) -> None:
        with self.lock:
            m = int(time.time() // 60)
            if m != self.minute:
                self._flush()
                self.minute, self.row = m, {"minute": m * 60, "ok": 0, "5xx": 0, "none": 0, "ms": [], "by": {}}
            k = "none" if code == 0 else "5xx" if code >= 500 else "ok"
            self.row[k] += 1
            self.row["by"].setdefault(host, {"ok": 0, "5xx": 0, "none": 0})[k] += 1
            self.row["ms"].append(ms)

    def flush(self) -> None:
        with self.lock:
            self._flush()

    def _flush(self) -> None:
        if not self.row:
            return
        ms = sorted(self.row.pop("ms"))
        self.row["p95_ms"] = round(ms[int(len(ms) * 0.95) - 1], 1) if ms else None
        self.log.write(self.row)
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
def machine() -> dict:
    os_release = dict(x.rstrip("\n").replace('"', "").partition("=")[::2] for x in open("/etc/os-release"))
    mem = next(int(x.split()[1]) for x in open("/proc/meminfo") if x.startswith("MemTotal"))
    return {"virt": sh("systemd-detect-virt").stdout.strip() or "unknown", "os": os_release.get("PRETTY_NAME", ""), "kernel": os.uname().release,
            "arch": os.uname().machine, "cpus": os.cpu_count(), "memory_mb": mem // 1024}


def one_deploy(a, app: str, env: str, n: int) -> dict:
    """Commits the change and waits for the platform to have done it."""
    before, t = active_release(app, env), time.monotonic()
    rec = {"n": n, "ts": utc(), "before": before[:12]}
    try:
        commit_change(Path(a.state_repo), app, n)
        while time.monotonic() - t < a.deploy_wait and active_release(app, env) == before:
            time.sleep(1)
        after = active_release(app, env)
        return {**rec, "after": after[:12], "active": bool(after and after != before), "seconds": round(time.monotonic() - t, 1)}
    except (RuntimeError, OSError, subprocess.SubprocessError) as e:
        return {**rec, "active": False, "error": str(e)[:300]}


def run(a) -> int:
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    logs = {n: Log(out / n) for n in LOGS}
    targets = [tuple(t.split("=", 1)) for t in a.target]
    app, env = a.deploy.split("/", 1) if a.deploy else (None, None)
    had = read_jsonl(out / "samples.jsonl")
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    goes_on = bool(had) and had[-1].get("boot") == boot and up() - had[-1].get("up", 0) <= HOLE * a.sample_every
    begun = stretches(had, a.sample_every)[-1][0]["up"] if goes_on else up()
    meta = {"started": utc(), "goes_on": goes_on, "hours": a.hours, "rate": a.rate if targets else 0,
            "deploy_every": a.deploy_every, "sample_every": a.sample_every, "targets": targets, "deploy": a.deploy, "release": release(),
            "tree": tree_digest(), "commit": a.commit or sh("git", "-C", str(ROOT), "rev-parse", "HEAD").stdout.strip(), "strange": strange()[:20],
            "tool": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), **machine()}
    logs["runs.jsonl"].write(meta)
    tr = Traffic(a.front, targets, logs["traffic.jsonl"], a.rate) if targets and a.rate > 0 else None
    if tr:
        tr.start()
    t0, end = up(), begun + a.hours * 3600
    next_sample, next_deploy, next_look = t0, (t0 + a.deploy_every if a.deploy_every and app else float("inf")), t0
    n = len(read_jsonl(out / "deploys.jsonl"))

    def look(**more) -> None:
        nonlocal next_look
        rec = {}
        if up() >= next_look:
            next_look = up() + 3600
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                rec["doctor"] = doctor_says()
        try:
            rec.update(sample(t0))
        except Exception as e:  # noqa: BLE001 - Docker that is being started again, say: a look that failed is on record, and the run goes on
            rec.update(ts=utc(), up=up(), boot=boot, release=release(), error=f"{type(e).__name__}: {e}"[:300])
        logs["samples.jsonl"].write({**rec, **more})
    deploying = None
    try:
        while up() < end:
            if up() >= next_sample:
                next_sample = up() + a.sample_every
                look()
            if up() >= next_deploy and not (deploying and deploying.is_alive()):
                n, next_deploy = n + 1, up() + a.deploy_every
                deploying = threading.Thread(target=lambda n=n: logs["deploys.jsonl"].write(one_deploy(a, app, env, n)), daemon=True)
                deploying.start()                  # the samples go on meanwhile
            time.sleep(max(.05, min(1, end - up(), next_sample - up())))
        if deploying:
            deploying.join(a.deploy_wait + 60)
    finally:
        if tr:
            tr.stop()
    look(last=True)
    return 0


# ----------------------------------------------------------------------------------------------- judge
def bound_of(path: str) -> int | None:
    for g, b in RECORDS:
        if fnmatch.fnmatch(path, g):
            return b
    return None


def med(xs: list[float]) -> float | None:
    return statistics.median(xs) if xs else None


def stretches(samples: list[dict], every: float) -> list[list[dict]]:
    """The samples, cut where the machine was started again or more than HOLE of them are missing."""
    out: list[list[dict]] = []
    for s in samples:
        last = out[-1][-1] if out else None
        if last and s.get("boot") == last.get("boot") and 0 <= s.get("up", 0) - last.get("up", 0) <= HOLE * every:
            out[-1].append(s)
        else:
            out.append([s])
    return out


def health(samples: list[dict]) -> dict:
    """What a median of the memory does not show: a unit that was killed and started again begins small each time."""
    failed = sorted({u for s in samples for u in s.get("failed") or []})
    again, kills, fds_, by_boot = {}, 0, {}, {}
    for s in samples:
        by_boot.setdefault(s.get("boot"), []).append(s)
    for rows in by_boot.values():
        for u in {u for s in rows for u in s.get("restarts") or {}}:
            seen = [(s.get("restarts") or {}).get(u, 0) for s in rows if "restarts" in s]
            if max(seen) > seen[0]:
                again[u] = again.get(u, 0) + max(seen) - seen[0]
        seen = [s["memory_kills"] for s in rows if "memory_kills" in s]
        kills += max(seen) - seen[0] if seen else 0
        for u in {u for s in rows for u in s.get("fds") or {}}:
            seen = [s["fds"][u] for s in rows if u in (s.get("fds") or {})]
            a, b = med(seen[:12]), med(seen[-12:])
            if len(seen) >= 24 and b > a * 1.5 + 20:
                fds_[u] = [a, b]
    looks = [s["doctor"] for s in samples if isinstance(s.get("doctor"), list)]
    new = sorted(set(looks[-1]) - set(looks[0])) if looks else []
    out = {"failed_units": failed, "started_again": again, "memory_kills": kills, "open_files": fds_, "doctor_new": new, "doctor_looks": len(looks),
           "samples_failed": sum("error" in s for s in samples)}
    return {"ok": not (failed or again or kills or fds_ or new) and bool(looks) and out["samples_failed"] <= len(samples) * .05, **out}


def judge(d: Path, hours: float = 72, memory_drift: float = 0.05, error_budget: float = 0.01,
          warmup: float = 3600) -> dict:
    everything = read_jsonl(d / "samples.jsonl")
    traffic = read_jsonl(d / "traffic.jsonl")
    deploys = read_jsonl(d / "deploys.jsonl")
    runs = read_jsonl(d / "runs.jsonl")
    out: dict = {"criteria": {}}
    c = out["criteria"]
    if not everything or not runs:
        return {"ok": False, "criteria": {"duration": {"ok": False, "why": "no samples"}}}
    faults = {n: why for n in LOGS if (why := broken(d / n))}
    c["log"] = {"ok": not faults, **({"faults": faults} if faults else {}), "lines": {n: len((d / n).read_bytes().splitlines()) if (d / n).exists() else 0 for n in LOGS}}
    virt = sorted({r.get("virt") or "unknown" for r in runs})
    c["host"] = {"ok": not set(virt) & {*CONTAINERS, "unknown"}, "virt": virt, **{k: runs[-1].get(k) for k in ("os", "kernel", "arch", "cpus", "memory_mb")}}
    if not c["host"]["ok"]:
        c["host"]["why"] = "a container shares its kernel with others: such a run tries the tool and the code, it is no server's"
    ids, trees = sorted({s.get("release") or "" for s in everything}), sorted({r.get("tree") or "" for r in runs})
    strangers = sorted({f for r in runs for f in r.get("strange") or []})
    c["candidate"] = {"ok": len(ids) == len(trees) == 1 and bool(ids[0] and trees[0]) and not strangers, "releases": ids, "digests": trees,
                      "commits": sorted({r["commit"] for r in runs if r.get("commit")}), "files_of_another_tree": strangers}
    every = max(r.get("sample_every") or 300 for r in runs)
    parts = stretches(everything, every)
    part = max(parts, key=lambda p: p[-1].get("up", 0) - p[0].get("up", 0))
    span = (part[-1].get("up", 0) - part[0].get("up", 0)) / 3600
    c["duration"] = {"ok": span >= hours, "hours": round(span, 2), "wanted": hours, "from": part[0]["ts"], "to": part[-1]["ts"], "stretches": len(parts),
                     "holes": [{"after": a[-1]["ts"], "until": b[0]["ts"], "machine_restarted": a[-1].get("boot") != b[0].get("boot")} for a, b in zip(parts, parts[1:])][:20]}
    samples, ts = part, [s.get("up", 0) for s in part]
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
    c["health"] = health(everything)
    samples = everything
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
    ran = sum(p[-1].get("up", 0) - p[0].get("up", 0) for p in parts)
    due = ran * (runs[-1].get("rate") or 0)
    c["requests"] = {"ok": bool(n) and rate <= error_budget and worst[0] <= error_budget and n >= due * .95, "requests": n, "due": round(due),
                     "answered": tot["ok"], "5xx": tot["5xx"], "no_answer": tot["none"],
                     "failed_share": None if rate is None else round(rate, 5),
                     "worst_hour_share": round(worst[0], 5), "budget": error_budget}
    if not n:
        c["requests"]["why"] = "no traffic was recorded"
    gap = runs[-1].get("deploy_every") or 0
    wanted = int(ran / gap * .9) if gap else 0
    c["deploys"] = {"ok": bool(deploys) and all(x.get("active") for x in deploys) and len(deploys) >= wanted, "deploys": len(deploys), "at_least": wanted,
                    "failed": [x.get("n") for x in deploys if not x.get("active")],
                    "seconds_p95": (sorted(x["seconds"] for x in deploys if "seconds" in x)[
                        max(int(len(deploys) * 0.95) - 1, 0)] if any("seconds" in x for x in deploys) else None)}
    if not deploys:
        c["deploys"]["why"] = "no deploy was recorded"
    out["ok"] = all(v["ok"] for v in c.values())
    out["files"] = {n: hashlib.sha256((d / n).read_bytes()).hexdigest() for n in LOGS if (d / n).exists()}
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
    r.add_argument("--commit", default="", help="for the record, where the tree has no .git: the commit it was copied from")
    j = sub.add_parser("judge")
    j.add_argument("dir")
    j.add_argument("--hours", type=float, default=72)
    j.add_argument("--memory-drift", type=float, default=0.05)
    j.add_argument("--error-budget", type=float, default=0.01)
    j.add_argument("--warmup", type=float, default=3600)
    j.add_argument("--write", action="store_true", help="keep the verdict beside the logs, as verdict.json")
    q = sub.add_parser("status")
    q.add_argument("dir")
    q.add_argument("--hours", type=float, default=72)
    a = ap.parse_args(argv)
    if a.cmd == "status":
        res = judge(Path(a.dir), a.hours)
        c = res["criteria"]
        d = c["duration"]
        print(f"{d.get('hours', 0)} of {a.hours:g} hours without a hole" + (f", from {d['from']} to {d['to']}; {d['stretches']} stretch(es)" if "from" in d else f": {d['why']}"))
        for k, v in c.items():
            if k != "duration" and not v["ok"]:
                print(f"  {k}: {json.dumps({x: y for x, y in v.items() if x != 'ok' and y not in ([], {}, 0, None)})[:600]}")
        return 0
    if a.cmd == "run":
        if a.target is None:
            a.target = ["hello/production=hello.poc.test", "hello/staging=hello-staging.poc.test",
                        "other/production=other.poc.test"]
        return run(a)
    res = judge(Path(a.dir), a.hours, a.memory_drift, a.error_budget, a.warmup)
    print(json.dumps(res, indent=1))
    if a.write:
        (Path(a.dir) / "verdict.json").write_text(json.dumps(res, indent=1) + "\n")
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
