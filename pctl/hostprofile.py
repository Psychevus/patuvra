"""Host profile: the platform measures the machine it runs on and reasons from the measurements.

Providers describe hardware ("8 vCPU", "NVMe", "Ryzen"); what an operator needs is what it *does*:
how long a durable commit takes, whether parallel I/O helps, whether other tenants steal CPU, how much
memory can really be promised to apps. This module answers that from a bounded self-test (~15 s, stdlib
only, no fio needed) and keeps a short history so a change in the machine (a provider migration, a noisy
neighbour, a degraded storage backend) becomes visible as a change in the numbers.

measure()       the self-test: flush latency (8 KiB write + fdatasync), random 4 KiB direct reads at
                queue depth 1 and with 16 parallel readers, CPU (sha256) on 1 and N threads, steal time.
quick()         flush + QD1 read only (~4 s): the periodic drift sample.
character()     deterministic interpretation: storage class, commit ceiling, CPU contention, a safe memory
                budget (total minus measured platform overhead, a page-cache floor and job headroom).
pg_hints()      PostgreSQL planner settings that follow from the storage measurements (never durability).
drift()         compares recent samples with the profile and explains what changed.
"""
from __future__ import annotations

import contextlib
import hashlib
import mmap
import os
import statistics
import tempfile
import threading
import time
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees

PAGE = 4096


def _pct(vals: list[float], p: float) -> float:
    v = sorted(vals)
    if not v:
        return 0.0
    k = min(len(v) - 1, max(0, round(p / 100 * (len(v) - 1))))
    return v[k]


def _cpu_times() -> tuple[int, int]:
    with safefs.ropen("/proc/stat") as f:
        x = [int(v) for v in f.readline().split()[1:9]]
    return sum(x), x[7]


# --------------------------------------------------------------------------- measurements

def _nameless(directory: str, prefix: str) -> int:
    """A new file on the disk of `directory` that has no name any more (0.27, R14-215): its descriptor. With a name it
    was there for the seconds of a measurement, up to 256 MiB, root's alone: `pctl broker-access check` called it a file
    Bridge cannot read, a backup of that moment copied it, and a measurement that was killed left it for good: what an
    older release left so goes here."""
    with os.scandir(directory) as names:
        left = [x.path for x in names if x.name.startswith(prefix) and x.is_file(follow_symlinks=False)]
    fd, path = tempfile.mkstemp(dir=directory, prefix=prefix)
    for name in (path, *left):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(name)
    return fd


def flush_latency(directory: str, seconds: float = 3.0, max_ops: int = 1500) -> dict:
    """8 KiB sequential overwrites of a preallocated file, each followed by fdatasync: exactly what a
    PostgreSQL WAL commit costs (WAL segments are preallocated, so no file-size metadata is flushed)."""
    # a fresh name made with O_EXCL | O_NOFOLLOW: the directory is the state tree, which the console broker writes.
    # Up to 0.21.0 the name was .paas-flush-<pid>, opened with O_TRUNC: a link planted for the next pids made the
    # hourly audit (root) overwrite whatever it pointed to with 16 MiB, a database file in a volume included
    fd = _nameless(directory, ".paas-flush-")
    lat = []
    try:
        span = 16 << 20
        os.write(fd, b"\0" * span)
        os.fsync(fd)
        buf = os.urandom(8192)
        end = time.monotonic() + seconds
        off = 0
        while time.monotonic() < end and len(lat) < max_ops:
            t = time.perf_counter()
            os.pwrite(fd, buf, off)
            os.fdatasync(fd)
            lat.append((time.perf_counter() - t) * 1000)
            off = (off + 8192) % span
    finally:
        os.close(fd)
    return {"ops": len(lat), "p50_ms": round(_pct(lat, 50), 3), "p99_ms": round(_pct(lat, 99), 3),
            "max_ms": round(max(lat), 3) if lat else None, "mean_ms": round(statistics.mean(lat), 3) if lat else None}


def _direct_file(directory: str, size: int) -> int:
    """A file of `size` random bytes: its descriptor. Readers reopen it through /proc/self/fd."""
    fd = _nameless(directory, ".paas-read-")
    chunk = os.urandom(1 << 20)
    try:
        for _ in range(size >> 20):
            os.write(fd, chunk)
        os.fsync(fd)
    except OSError:
        os.close(fd)
        raise
    return fd


def random_reads(path: str, size: int, seconds: float, threads: int = 1) -> dict:
    """Direct (uncached) 4 KiB reads at random aligned offsets; threads release the GIL during I/O."""
    lat: list[float] = []
    lock = threading.Lock()
    stop = time.monotonic() + seconds
    blocks = size // PAGE

    def worker(seed: int):
        import random
        rnd = random.Random(seed)
        buf = mmap.mmap(-1, PAGE)                      # page-aligned, as O_DIRECT requires
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECT", 0))
        mine = []
        try:
            while time.monotonic() < stop:
                off = rnd.randrange(blocks) * PAGE
                t = time.perf_counter()
                os.preadv(fd, [buf], off)
                mine.append((time.perf_counter() - t) * 1000)
        finally:
            os.close(fd)
            buf.close()
        with lock:
            lat.extend(mine)
    ts = [threading.Thread(target=worker, args=(i,)) for i in range(threads)]
    t0 = time.monotonic()
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    el = time.monotonic() - t0
    return {"threads": threads, "iops": round(len(lat) / el), "p50_ms": round(_pct(lat, 50), 3), "p99_ms": round(_pct(lat, 99), 3)}


def cpu_throughput(threads: int, seconds: float = 2.0) -> float:
    """MB/s of sha256 over in-memory data (hashlib releases the GIL for large buffers)."""
    data = os.urandom(4 << 20)
    done = [0] * threads
    stop = time.monotonic() + seconds

    def w(i):
        while time.monotonic() < stop:
            hashlib.sha256(data).digest()
            done[i] += len(data)
    ts = [threading.Thread(target=w, args=(i,)) for i in range(threads)]
    t0 = time.monotonic()
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return round(sum(done) / (time.monotonic() - t0) / 1e6, 1)


def backing_disk(directory: str) -> str | None:
    """The whole disk under a directory: st_dev -> /sys/dev/block -> its parent when it is a partition,
    through device-mapper (LVM, LUKS) to the first underlying disk. None for virtual filesystems."""
    try:
        dev = os.stat(directory).st_dev
        node = os.path.realpath(f"/sys/dev/block/{os.major(dev)}:{os.minor(dev)}")
    except OSError:
        return None
    for _ in range(8):
        if not os.path.isdir(node):
            return None
        slaves = os.path.join(node, "slaves")
        if os.path.isdir(slaves) and os.listdir(slaves):           # dm-*: follow to what it is built on
            node = os.path.realpath(os.path.join(slaves, sorted(os.listdir(slaves))[0]))
            continue
        if os.path.exists(os.path.join(node, "partition")):         # vda1 -> vda
            node = os.path.dirname(node)
        name = os.path.basename(node)
        return name if os.path.isdir(f"/sys/block/{name}") else None
    return None


def facts(directory: str = "/var/lib/paas") -> dict:
    def read(p, default=""):
        try:
            with safefs.ropen(p) as f:
                return f.read().strip()
        except OSError:
            return default
    cpu = next((l.split(":", 1)[1].strip() for l in read("/proc/cpuinfo").splitlines() if l.startswith("model name")), "?")
    hv = "hypervisor" in read("/proc/cpuinfo")
    mem = int(next((l.split()[1] for l in read("/proc/meminfo").splitlines() if l.startswith("MemTotal")), "0")) // 1024
    disk = None
    first = backing_disk(directory) if os.path.isdir(directory) else None
    candidates = [first] if first else [d for d in sorted(os.listdir("/sys/block"))
                                        if not d.startswith(("loop", "ram", "zram", "dm-", "sr", "fd", "nbd"))]
    for d in candidates:
        q = f"/sys/block/{d}/queue"
        disk = {"device": d, "driver": os.path.basename(os.path.realpath(f"/sys/block/{d}/device/driver")) if os.path.exists(f"/sys/block/{d}/device/driver") else None,
                "queues": len(os.listdir(f"/sys/block/{d}/mq")) if os.path.isdir(f"/sys/block/{d}/mq") else None,
                "scheduler": (read(f"{q}/scheduler").split("[")[1].split("]")[0] if "[" in read(f"{q}/scheduler") else read(f"{q}/scheduler")) or None,
                "write_cache": read(f"{q}/write_cache") or None, "size_gib": round(int(read(f"/sys/block/{d}/size", "0")) * 512 / 2**30)}
        break
    vulns = {}
    vd = "/sys/devices/system/cpu/vulnerabilities"
    if os.path.isdir(vd):
        vulns = {v: read(f"{vd}/{v}") for v in sorted(os.listdir(vd)) if not read(f"{vd}/{v}").startswith("Not affected")}
    return {"cpu_model": cpu, "vcpus": os.cpu_count(), "virtualized": hv, "memory_mb": mem, "disk": disk,
            "kernel": os.uname().release, "cpu_vulnerabilities_reported": vulns}


def measure(directory: str = "/var/lib/paas", read_mb: int = 256) -> dict:
    st = os.statvfs(directory)
    if st.f_bavail * st.f_frsize < (read_mb + 1024) << 20:
        raise RuntimeError("not enough free space for the self-test")
    t0 = time.monotonic()
    c0 = _cpu_times()
    out = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "facts": facts(directory), "directory": directory}
    out["flush"] = flush_latency(directory)
    fd = _direct_file(directory, read_mb << 20)
    try:
        out["read_qd1"] = random_reads(f"/proc/self/fd/{fd}", read_mb << 20, 2.0, 1)
        out["read_parallel"] = random_reads(f"/proc/self/fd/{fd}", read_mb << 20, 2.0, 16)
    finally:
        os.close(fd)
    n = os.cpu_count() or 1
    one = cpu_throughput(1)
    alln = cpu_throughput(n)
    out["cpu"] = {"sha256_mb_s_1": one, f"sha256_mb_s_{n}": alln, "scaling": round(alln / one, 2) if one else None}
    c1 = _cpu_times()
    out["steal_pct"] = round((c1[1] - c0[1]) * 100 / max(1, c1[0] - c0[0]), 3)
    out["seconds"] = round(time.monotonic() - t0, 1)
    return out


def quick(directory: str = "/var/lib/paas") -> dict:
    c0 = _cpu_times()
    f = flush_latency(directory, seconds=2.0)
    fd = _direct_file(directory, 64 << 20)
    try:
        r = random_reads(f"/proc/self/fd/{fd}", 64 << 20, 1.0, 1)
    finally:
        os.close(fd)
    c1 = _cpu_times()
    return {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "flush_p50_ms": f["p50_ms"], "flush_p99_ms": f["p99_ms"],
            "read_qd1_p50_ms": r["p50_ms"], "steal_pct": round((c1[1] - c0[1]) * 100 / max(1, c1[0] - c0[0]), 3)}


# --------------------------------------------------------------------------- reasoning (pure, unit-tested)

def safe_budget_now_mb(memory: dict, other_now_mb: int) -> int:
    """The profiled safe budget, corrected for the other workloads running now instead of at profiling time
    (a VM started after the profile takes its memory from the apps' share)."""
    parts = ("total_mb", "platform_mb", "page_cache_floor_mb", "jobs_headroom_mb", "kernel_margin_mb")
    if all(k in memory for k in parts):
        base = memory["total_mb"] - sum(memory[k] for k in parts[1:])
    else:                                                         # a profile older than these fields
        base = memory["safe_budget_mb"] + memory.get("other_workloads_mb", 0)
    return max(0, (base - other_now_mb) // 256 * 256)


def character(p: dict, platform_rss_mb: int = 300, other_rss_mb: int = 0) -> dict:
    """What the measurements mean for the workloads this platform runs."""
    fl, r1, rp = p["flush"], p["read_qd1"], p["read_parallel"]
    scaling = rp["iops"] / max(1, r1["iops"])
    if scaling < 1.5:
        storage = "single-queue: parallel I/O does not help (typical of an emulated IDE/SATA disk)"
    elif r1["p50_ms"] < 0.25:
        storage = "low-latency flash with working queues"
    else:
        storage = "high-latency storage (network block device or spinning disk)"
    if fl["p50_ms"] < 0.3:
        durable = "flushes are nearly free (a cache with power-loss protection)"
    else:
        durable = (f"a durable commit waits ~{fl['p50_ms']:.1f} ms for the storage flush (p99 {fl['p99_ms']:.1f} ms): "
                   f"at most ~{1000 / fl['p50_ms']:.0f} commits/s per serial writer; concurrent writers share flushes")
    n = p["facts"]["vcpus"] or 1
    cpu_scale = (p.get("cpu") or {}).get("scaling") or 0
    steal = p.get("steal_pct", 0)
    if steal > 5:
        cpu = f"contended: other tenants take {steal:.1f}% of CPU time"
    elif cpu_scale and cpu_scale < 0.6 * n:
        cpu = f"{n} vCPUs scale to only {cpu_scale:.1f}x: shared cores or throttling"
    else:
        cpu = f"{n} vCPUs behave like dedicated cores right now (steal {steal:.2f}%, {cpu_scale:.1f}x scaling)"
    total = p["facts"]["memory_mb"]
    cache_floor = max(1024, total // 10)            # keep page cache for the databases and the OS
    jobs = 512                                       # console, broker, timers, tunnel, peaks of pctl itself
    # other_rss_mb: what other workloads on the same machine hold (a VM, a build, a service outside containers);
    # the apps cannot be promised memory those already use
    budget = max(0, (total - platform_rss_mb - other_rss_mb - cache_floor - jobs - 256) // 256 * 256)
    return {"storage": storage, "durable_commit": durable, "cpu": cpu, "queue_scaling": round(scaling, 1),
            "commit_ceiling_per_writer": round(1000 / fl["p50_ms"]) if fl["p50_ms"] else None,
            "memory": {"total_mb": total, "platform_mb": platform_rss_mb, "other_workloads_mb": other_rss_mb,
                       "page_cache_floor_mb": cache_floor,
                       "jobs_headroom_mb": jobs, "kernel_margin_mb": 256, "safe_budget_mb": budget}}


def pg_hints(p: dict) -> dict:
    """Planner settings that follow from measured storage. None of them changes durability."""
    if not p:
        return {}
    r1, rp = p["read_qd1"], p["read_parallel"]
    fast = r1["p50_ms"] < 0.25
    queues = rp["iops"] / max(1, r1["iops"]) >= 4
    return {"random_page_cost": "1.1" if fast else "4", "effective_io_concurrency": "16" if queues else "1",
            "maintenance_io_concurrency": "16" if queues else "2"}


def drift(profile: dict, samples: list[dict]) -> list[dict]:
    """Recent quick samples against the profile: sustained changes only (two consecutive samples)."""
    if not profile or len(samples) < 2:
        return []
    base_f, base_r = profile["flush"]["p99_ms"], profile["read_qd1"]["p50_ms"]
    last2 = samples[-2:]
    out = []
    if all(s["flush_p99_ms"] > max(3 * base_f, base_f + 10) for s in last2):
        out.append({"severity": "medium", "kind": "storage_flush_degraded",
                    "title": "Storage flushes are much slower than this host's profile",
                    "detail": f"flush p99 {last2[-1]['flush_p99_ms']:.1f} ms in the last two samples vs {base_f:.1f} ms when profiled",
                    "next": "database commits are slower for every app; check the provider's status, then re-profile (pctl host --measure)"})
    if all(s["read_qd1_p50_ms"] > max(4 * base_r, base_r + 0.5) for s in last2):
        out.append({"severity": "medium", "kind": "storage_read_degraded", "title": "Random reads are much slower than profiled",
                    "detail": f"{last2[-1]['read_qd1_p50_ms']:.2f} ms vs {base_r:.2f} ms", "next": "check the provider's storage status"})
    if all(s["steal_pct"] > 5 for s in last2):
        out.append({"severity": "medium", "kind": "cpu_steal", "title": "Other tenants are taking CPU time",
                    "detail": f"steal {last2[-1]['steal_pct']:.1f}% in the last two samples",
                    "next": "latency rises under load; if it persists, ask the provider or move to dedicated vCPUs"})
    return out
