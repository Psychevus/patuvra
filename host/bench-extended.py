#!/usr/bin/env python3
"""Extended host benchmark: the numbers capacity planning needs, measured the same way every run.

    host/bench-extended.py LABEL [--only disk,cpu,net,docker,pg] [--pg-scale 50]

Writes /root/platform-evidence/bench-extended-LABEL.json. Root, on the host; runs at nice 10.

Sections (each one cleans up after itself, also on failure):
  disk    fio on a 1 GiB file in /var/tmp, direct I/O: 4k random read at QD 1/4/16/64 and 4 jobs x QD 32,
          4k random write QD 1/32, 8k 70/30 read-write QD 16 (database-like), 8k write + fsync and
          + fdatasync at QD 1 (WAL-like). IOPS, mean, p50, p99, p99.9 latency. ~2.5 min.
  cpu     sysbench prime 10k at 1/2/4/8 threads (scaling), memory bandwidth, steal time over the run.
  net     download throughput (a public speed-test file) and TCP connect latency to the places this
          host talks to. Sends no identifying data; upload is measured against the off-site backup target.
  docker  build of a synthetic image (20,000 files, no network), push to a throw-away loopback
          registry, then a pull of layers the daemon does not have (decompress + extract), all timed.
  pg      a temporary PostgreSQL service created through `pctl service create` (the real path):
          pgbench init, read-write and read-only TPS with 1 and 8 clients (durable defaults: fsync on,
          synchronous_commit on), then `pctl service backup` and `pctl service drill` timings on that
          data, then the service is purged.

Never touches live databases, app data or the platform's own registry contents.
"""
import json, os, shutil, statistics, subprocess, sys, tempfile, time

EVID = "/root/platform-evidence"
FIO = "/var/tmp/paas-bench-ext.fio"


def sh(cmd, **kw):
    kw.setdefault("capture_output", True); kw.setdefault("text", True)
    return subprocess.run(cmd, **kw)


def nice(cmd):
    return ["nice", "-n", "10"] + cmd


def ms(t0):
    return round((time.monotonic() - t0) * 1000)


def pct(lat, key):
    v = (lat.get("percentile") or {}).get(key)
    return round(v / 1e6, 3) if v is not None else None


# ---------------------------------------------------------------- disk
def disk():
    def job(name, rw, bs, qd, jobs=1, extra=()):
        r = sh(nice(["fio", f"--name={name}", f"--filename={FIO}", "--size=1G", f"--rw={rw}", f"--bs={bs}",
                     f"--iodepth={qd}", f"--numjobs={jobs}", "--ioengine=libaio", "--direct=1", "--runtime=10",
                     "--time_based", "--group_reporting", "--percentile_list=50:99:99.9",
                     "--output-format=json", *extra]))
        j = json.loads(r.stdout)["jobs"][0]
        out = {"rw": rw, "bs": bs, "qd": qd, "jobs": jobs}
        for side in ("read", "write"):
            s = j[side]
            if s["io_bytes"]:
                lat = s["clat_ns"]
                out[side] = {"iops": round(s["iops"]), "mb_s": round(s["bw_bytes"] / 1048576, 1),
                             "lat_mean_ms": round(lat["mean"] / 1e6, 3), "p50_ms": pct(lat, "50.000000"),
                             "p99_ms": pct(lat, "99.000000"), "p999_ms": pct(lat, "99.900000")}
        if j.get("sync", {}).get("lat_ns", {}).get("N"):
            sl = j["sync"]["lat_ns"]
            out["sync"] = {"mean_ms": round(sl["mean"] / 1e6, 3), "p99_ms": pct(sl, "99.000000"),
                           "p999_ms": pct(sl, "99.900000")}
        return out
    try:
        sh(nice(["fio", "--name=warm", f"--filename={FIO}", "--size=1G", "--rw=write", "--bs=1M", "--direct=1",
                 "--ioengine=libaio", "--iodepth=8"]))
        res = {}
        for qd in (1, 4, 16, 64):
            res[f"randread_4k_qd{qd}"] = job(f"rr{qd}", "randread", "4k", qd)
        res["randread_4k_4x_qd32"] = job("rr4x32", "randread", "4k", 32, jobs=4)
        res["randwrite_4k_qd1"] = job("rw1", "randwrite", "4k", 1)
        res["randwrite_4k_qd32"] = job("rw32", "randwrite", "4k", 32)
        res["randrw70_8k_qd16"] = job("mix", "randrw", "8k", 16, extra=("--rwmixread=70",))
        res["write_8k_qd1_fsync"] = job("fsync", "write", "8k", 1, extra=("--fsync=1",))
        res["write_8k_qd1_fdatasync"] = job("fdsync", "write", "8k", 1, extra=("--fdatasync=1",))
        res["seqread_1m_qd8"] = job("sr", "read", "1M", 8)
        res["seqwrite_1m_qd8"] = job("sw", "write", "1M", 8)
        return res
    finally:
        if os.path.exists(FIO):
            os.unlink(FIO)


# ---------------------------------------------------------------- cpu
def cpu_times():
    f = [int(x) for x in open("/proc/stat").readline().split()[1:9]]
    return sum(f), f[7]  # total, steal


def cpu():
    n = os.cpu_count()
    res = {"vcpus": n, "model": next(l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")),
           "prime10k_events_s": {}}
    t0, s0 = cpu_times()
    threads = sorted({1, 2, 4, n})
    for t in threads:
        r = sh(nice(["sysbench", "cpu", "--cpu-max-prime=10000", f"--threads={t}", "--time=15", "run"]))
        ev = float(next(l.split(":")[1] for l in r.stdout.splitlines() if "events per second" in l))
        res["prime10k_events_s"][str(t)] = round(ev)
    t1, s1 = cpu_times()
    one = res["prime10k_events_s"]["1"]
    res["scaling"] = {k: round(v / one, 2) for k, v in res["prime10k_events_s"].items()}
    res["steal_pct_during_run"] = round((s1 - s0) * 100 / max(1, t1 - t0), 3)
    for op in ("read", "write"):
        # 64 MiB blocks per thread are far larger than the 32 MiB L3: this measures DRAM, not cache
        r = sh(nice(["sysbench", "memory", "--memory-block-size=64M", "--memory-total-size=128G", f"--memory-oper={op}",
                     f"--threads={n}", "run"]))
        line = next(l for l in r.stdout.splitlines() if "MiB/sec" in l)
        res[f"mem_{op}_gib_s"] = round(float(line.split("(")[1].split()[0]) / 1024, 1)
    sar = sh(["sar", "-u"])  # today's history from sysstat (10-minute samples)
    if sar.returncode == 0:
        steals = [float(l.split()[-2]) for l in sar.stdout.splitlines()
                  if l[:2].isdigit() and "%" not in l and len(l.split()) >= 8]
        if steals:
            res["steal_today_sar"] = {"samples": len(steals), "mean_pct": round(statistics.mean(steals), 2),
                                      "max_pct": max(steals)}
    return res


# ---------------------------------------------------------------- net
def net():
    res = {}
    # Only endpoints published for speed testing, fetched with curl's own user agent. Upload is not measured
    # here: the upload path that matters is the off-site backup target, measured when one is configured.
    down = []
    for url in ["https://fsn1-speed.hetzner.com/100MB.bin"] * 3:
        r = sh(["curl", "-s", "-o", "/dev/null", "-m", "60", "-w", "%{http_code} %{speed_download}", url])
        code, _, speed = r.stdout.partition(" ")
        if r.returncode == 0 and code == "200":
            down.append(float(speed) * 8 / 1e6)
    res["download_mbit_s"] = {"runs": [round(x) for x in down], "median": round(statistics.median(down)) if down else None,
                              "source": "Hetzner FSN1 public 100 MB test file"}
    targets = {"cloudflare": "https://1.1.1.1/", "github": "https://github.com/", "ghcr": "https://ghcr.io/",
               "docker_hub": "https://registry-1.docker.io/v2/", "supabase_fra": "https://aws-0-eu-central-1.pooler.supabase.com/",
               "neon_aws_eu_central_1": "https://console.neon.tech/", "r2": "https://r2.cloudflarestorage.com/"}
    res["tcp_connect_ms"] = {}
    for name, url in targets.items():
        vals = []
        for _ in range(7):
            r = sh(["curl", "-s", "-o", "/dev/null", "-m", "5", "-w", "%{time_connect} %{time_namelookup}", url])
            try:
                c, d = (float(x) for x in r.stdout.split())
                if c > 0:
                    vals.append((c - d) * 1000)
            except ValueError:
                pass
        res["tcp_connect_ms"][name] = {"median": round(statistics.median(vals), 1), "max": round(max(vals), 1)} if vals else None
    p = sh(["ping", "-c", "20", "-i", "0.2", "-q", "1.1.1.1"])
    for l in p.stdout.splitlines():
        if "packet loss" in l:
            res["ping_1111_loss"] = l.split(",")[2].strip()
        if l.startswith("rtt"):
            mn, avg, mx, md = l.split("=")[1].split()[0].split("/")
            res["ping_1111_ms"] = {"min": float(mn), "avg": float(avg), "max": float(mx), "mdev": float(md)}
    return res


# ---------------------------------------------------------------- docker
def docker():
    reg, port, tag = "paas-bench-registry", "5099", "127.0.0.1:5099/paas-bench/build:1"
    base = sh(["docker", "image", "ls", "-q", "127.0.0.1:5000/testapp:v1"]).stdout.strip()
    if not base:
        return {"skipped": "no local base image (127.0.0.1:5000/testapp:v1)"}
    ctx = tempfile.mkdtemp(prefix="paas-bench-build-", dir="/var/tmp")
    res = {}
    try:
        files = os.path.join(ctx, "files"); os.mkdir(files)
        total = 0
        for i in range(20000):  # node_modules-like: many small files, half compressible text
            d = os.path.join(files, f"d{i // 500:03d}")
            os.makedirs(d, exist_ok=True)
            size = 1024 + (i * 7919) % 15360
            data = os.urandom(size // 2) + (b"export function f(){return 1}\n" * (size // 60))
            with open(os.path.join(d, f"f{i}.js"), "wb") as f:
                f.write(data)
            total += len(data)
        res["context"] = {"files": 20000, "mb": round(total / 1048576)}
        with open(os.path.join(ctx, "Dockerfile"), "w") as f:
            f.write("FROM 127.0.0.1:5000/testapp:v1\nUSER root\nCOPY files /bench/files\n"
                    "RUN find /bench/files -type f | wc -l > /bench/count && cat /bench/files/d000/f0.js > /dev/null\n")
        sh(["docker", "run", "-d", "--name", reg, "-p", f"127.0.0.1:{port}:5000", "--tmpfs", "/var/lib/registry:size=1g",
            "registry:3"], check=True)
        time.sleep(1.5)
        t = time.monotonic()
        b = sh(nice(["docker", "build", "--no-cache", "-q", "-t", tag, ctx]))
        res["build_ms"] = ms(t)
        if b.returncode:
            res["build_error"] = b.stderr.strip()[-300:]
            return res
        t = time.monotonic(); sh(["docker", "push", "-q", tag], check=True); res["push_ms"] = ms(t)
        sh(["docker", "rmi", tag], check=True)
        t = time.monotonic(); sh(["docker", "pull", "-q", tag], check=True); res["pull_extract_ms"] = ms(t)
        res["image_mb"] = round(int(sh(["docker", "image", "inspect", "-f", "{{.Size}}", tag]).stdout) / 1048576)
        res["note"] = "pull is from a loopback registry: decompress + extract of layers new to the daemon, no internet"
        return res
    finally:
        sh(["docker", "rm", "-f", reg]); sh(["docker", "rmi", "-f", tag]); sh(["docker", "builder", "prune", "-f"])
        shutil.rmtree(ctx, ignore_errors=True)


# ---------------------------------------------------------------- pg
def pg(scale):
    name = "benchpg"
    c = f"paas-svc-{name}"
    if sh(["docker", "inspect", c]).returncode == 0:
        return {"skipped": f"service {name} already exists"}
    res = {"scale": scale}

    def psql(sql, db="postgres"):
        return sh(["docker", "exec", "-u", "postgres", c, "psql", "-qtAX", "-d", db, "-c", sql], check=True).stdout.strip()

    def bench(args, label):
        r = sh(["docker", "exec", "-u", "postgres", c, "pgbench", "-n", *args, "bench"])
        tps = lat = None
        for l in r.stdout.splitlines():
            if l.startswith("tps ="):
                tps = round(float(l.split()[2]))
            if l.startswith("latency average"):
                lat = float(l.split("=")[1].split()[0])
        res[label] = {"tps": tps, "latency_avg_ms": lat}
    try:
        t = time.monotonic()
        r = sh(["pctl", "--json", "service", "create", "postgres", name, "--memory", "1g"])
        if r.returncode:
            return {"error": (r.stderr or r.stdout).strip()[-300:]}
        res["create_ms"] = ms(t)
        res["settings"] = dict(l.split("|") for l in psql(
            "select name, setting from pg_settings where name in "
            "('shared_buffers','fsync','synchronous_commit','full_page_writes','max_connections','wal_level')").splitlines())
        psql("create database bench")
        t = time.monotonic()
        sh(["docker", "exec", "-u", "postgres", c, "pgbench", "-i", "-q", "-s", str(scale), "bench"], check=True)
        res["init_ms"] = ms(t)
        res["db_mb"] = int(psql("select pg_database_size('bench')/1048576"))
        bench(["-c", "1", "-T", "30"], "rw_1client")
        bench(["-c", "8", "-j", "4", "-T", "60"], "rw_8clients")
        bench(["-S", "-c", "8", "-j", "4", "-T", "30"], "ro_8clients")
        # a fingerprint of the data, to show the drill restored the same content
        res["accounts_sum"] = psql("select sum(abalance)::text || '/' || count(*) from pgbench_accounts", "bench")
        t = time.monotonic()
        b = sh(["pctl", "--json", "service", "backup", name])
        res["backup_ms"] = ms(t); res["backup_ok"] = b.returncode == 0
        t = time.monotonic()
        d = sh(["pctl", "--json", "service", "drill", name])
        res["drill_ms"] = ms(t); res["drill_ok"] = d.returncode == 0
        try:
            dj = json.loads(d.stdout)
            res["drill"] = {k: dj.get(k) for k in ("ok", "restore_s", "rows_expected", "rows_restored", "databases") if k in dj}
        except ValueError:
            res["drill_raw"] = d.stdout.strip()[-300:]
        return res
    finally:
        sh(["pctl", "service", "delete", name, "--confirm", name, "--purge"])
        if sh(["docker", "inspect", c]).returncode == 0:  # purge refused (e.g. no backup): remove by hand
            sh(["docker", "rm", "-f", c]); sh(["docker", "volume", "rm", f"paas-svc-{name}-data"])


def main():
    if os.geteuid() != 0:
        sys.exit("run as root")
    args = sys.argv[1:]
    if not args or args[0].startswith("-"):
        sys.exit(__doc__)
    label, only, scale = args[0], ["disk", "cpu", "net", "docker", "pg"], 50
    if "--only" in args:
        only = args[args.index("--only") + 1].split(",")
    if "--pg-scale" in args:
        scale = int(args[args.index("--pg-scale") + 1])
    out = {"label": label, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "kernel": os.uname().release,
           "root_driver": os.path.basename(os.path.realpath("/sys/block/vda/device/driver")) if os.path.exists("/sys/block/vda") else None}
    fns = {"disk": disk, "cpu": cpu, "net": net, "docker": docker, "pg": lambda: pg(scale)}
    for s in only:
        t = time.monotonic()
        print(f"[{s}] ...", file=sys.stderr, flush=True)
        try:
            out[s] = fns[s]()
        except Exception as e:  # one failed section must not lose the others
            out[s] = {"error": f"{type(e).__name__}: {e}"[:400]}
        out.setdefault("section_s", {})[s] = round(time.monotonic() - t, 1)
    path = f"{EVID}/bench-extended-{label}.json"
    os.makedirs(EVID, exist_ok=True)
    prev = {}
    if os.path.exists(path) and len(only) < 5:  # partial re-run: keep the other sections
        prev = json.load(open(path))
    prev.update(out)
    with open(path, "w") as f:
        json.dump(prev, f, indent=2)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
