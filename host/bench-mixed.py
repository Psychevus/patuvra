#!/usr/bin/env python3
"""Mixed workload: does a busy database hurt the apps beside it, and does a backup hurt both?

    host/bench-mixed.py OUT.json [--seconds 60] [--rps 80] [--tps 300] [--host hello.poc.test]

Phases of --seconds each: idle; app with plain pages only; app alone; database alone; app + database;
app + database + a backup-style dump (pg_dump -Fc in a loop, the read side of a nightly backup). Each
phase also records how often the kernel throttled the app's CPU quota. In every phase a WAL-like probe does
8k writes + fdatasync at 20 per second, so flush latency is seen under each load.

Load is fixed-rate (open-loop): latency is measured from when a request or transaction was due, so
queueing counts and nothing is driven to saturation. This measures interference, not maximum
throughput. App traffic is 80 % plain pages and 20 % pages with 10 ms of CPU work (like server rendering),
sent to an existing test route through the front door. The database is a temporary PostgreSQL service,
created and purged through pctl (durable defaults: fsync, synchronous_commit, full_page_writes on).
It never touches live data and never tunes anything. Root, on the host.
"""
import argparse, http.client, json, queue, random, statistics, subprocess, sys, threading, time

SVC = "benchmix"
C = f"paas-svc-{SVC}"
FIO = "/var/tmp/paas-bench-mixed.fio"


def sh(cmd, **kw):
    kw.setdefault("capture_output", True); kw.setdefault("text", True)
    return subprocess.run(cmd, **kw)


def pct(v, q):
    if not v:
        return None
    v = sorted(v)
    return round(v[min(len(v) - 1, int(q / 100 * len(v)))], 2)


def summary(lat, errors=0, due=None):
    return {"n": len(lat), "errors": errors, "p50_ms": pct(lat, 50), "p90_ms": pct(lat, 90), "p99_ms": pct(lat, 99),
            "p999_ms": pct(lat, 99.9), "max_ms": round(max(lat), 2) if lat else None,
            **({"achieved_of_due": round(len(lat) / due, 3)} if due else {})}


# ------------------------------------------------------------------ app load (open loop)
def app_load(host, rps, seconds, cpu_frac, out):
    q: "queue.Queue[float | None]" = queue.Queue()
    lat, errs, lock = [], [0], threading.Lock()

    def worker():
        conn = None
        while True:
            due = q.get()
            if due is None:
                return
            path = "/cpu?sec=0.01" if random.random() < cpu_frac else "/"
            try:
                if conn is None:
                    conn = http.client.HTTPConnection("127.0.0.1", 8080, timeout=10)
                conn.request("GET", path, headers={"Host": host})
                r = conn.getresponse(); r.read()
                ok = r.status == 200
            except (OSError, http.client.HTTPException):
                ok, conn = False, None
            with lock:
                if ok:
                    lat.append((time.monotonic() - due) * 1000)
                else:
                    errs[0] += 1
    ws = [threading.Thread(target=worker, daemon=True) for _ in range(48)]
    for w in ws:
        w.start()
    t0 = time.monotonic(); n = int(rps * seconds)
    for i in range(n):
        due = t0 + i / rps
        d = due - time.monotonic()
        if d > 0:
            time.sleep(d)
        q.put(due)
    for _ in ws:
        q.put(None)
    for w in ws:
        w.join(timeout=15)
    out["app"] = summary(lat, errs[0], n)


# ------------------------------------------------------------------ database load (pgbench at a fixed rate)
def db_load(tps, seconds, out, tag):
    sh(["docker", "exec", C, "sh", "-c", "rm -f /tmp/mix.*"])
    r = sh(["docker", "exec", "-u", "postgres", C, "pgbench", "-n", "-c", "8", "-j", "4", "-T", str(seconds), "-R", str(tps),
            "-l", "--log-prefix=/tmp/mix", "bench"])
    logs = sh(["docker", "exec", C, "sh", "-c", "cat /tmp/mix.* 2>/dev/null; rm -f /tmp/mix.*"]).stdout
    lat = []
    for line in logs.splitlines():
        p = line.split()
        if len(p) >= 6:
            lag = int(p[6]) if len(p) >= 7 else 0
            lat.append((int(p[2]) + lag) / 1000)          # transaction time + schedule lag, in ms
    tps_got = next((round(float(l.split()[2])) for l in r.stdout.splitlines() if l.startswith("tps =")), None)
    out["db"] = {**summary(lat, due=tps * seconds), "tps": tps_got, "rc": r.returncode}


# ------------------------------------------------------------------ backup-style dump
def dump_loop(seconds, zlevel, out):
    """The read side of a nightly backup: full custom-format dumps, streamed out of the container and
    discarded. A failure is recorded and backs off, so a broken dump never turns into an exec storm."""
    end, n, t, fails, err = time.monotonic() + seconds, 0, [], 0, None
    while time.monotonic() < end:
        t0 = time.monotonic()
        r = sh(["sh", "-c", f"docker exec -u postgres {C} pg_dump -Fc -Z {zlevel} -d bench | wc -c"])
        size = int((r.stdout or "0").split()[0] or 0)
        if r.returncode == 0 and size > 1_000_000:
            n += 1; t.append(time.monotonic() - t0)
        else:
            fails += 1; err = err or (r.stderr or f"dump of {size} bytes")[-300:]
            time.sleep(2)
    out["dump"] = {"compression": zlevel, "dumps": n, "mean_s": round(statistics.mean(t), 2) if t else None, "failed": fails, "first_error": err,
                   "bytes": size if n else None}


# ------------------------------------------------------------------ WAL-like flush probe
def flush_probe(seconds, out):
    r = sh(["fio", "--name=probe", f"--filename={FIO}", "--size=32M", "--rw=write", "--bs=8k", "--ioengine=sync",
            "--fdatasync=1", "--rate_iops=20", f"--runtime={seconds}", "--time_based",
            "--percentile_list=50:99:100", "--output-format=json"])
    s = json.loads(r.stdout)["jobs"][0]["sync"]["lat_ns"]
    pc = s.get("percentile") or {}
    out["flush"] = {"p50_ms": round(pc.get("50.000000", 0) / 1e6, 2), "p99_ms": round(pc.get("99.000000", 0) / 1e6, 2),
                    "max_ms": round(pc.get("100.000000", 0) / 1e6, 2), "n": s.get("N")}


def cpu():
    v = [int(x) for x in open("/proc/stat").readline().split()[1:]]
    return sum(v[:3]), v[3] + v[4], v[7], sum(v)


def app_cgroups(host):
    """cpu.stat files of the app behind `host` (its first label is the app name, production env)."""
    app = host.split(".")[0]
    ids = sh(["docker", "ps", "-q", "--no-trunc", "--filter", f"label=paas.app={app}", "--filter", "label=paas.env=production"]).stdout.split()
    return [f"/sys/fs/cgroup/system.slice/docker-{i}.scope/cpu.stat" for i in ids]


def throttle(files):
    tot = {"nr_periods": 0, "nr_throttled": 0, "throttled_usec": 0}
    for f in files:
        try:
            for line in open(f):
                k, v = line.split()
                if k in tot:
                    tot[k] += int(v)
        except OSError:
            pass
    return tot


def phase(name, a, parts):
    res, threads = {"phase": name}, []
    cg = app_cgroups(a.host); t0 = throttle(cg)
    dbid = sh(["docker", "inspect", "-f", "{{.Id}}", C]).stdout.strip()
    dbcg = [f"/sys/fs/cgroup/system.slice/docker-{dbid}.scope/cpu.stat"]; d0 = throttle(dbcg)
    c0 = cpu()
    def guarded(fn, *args):          # a crashed worker must show up in the results, not vanish
        try:
            fn(*args)
        except Exception as e:
            res.setdefault("worker_errors", []).append(f"{fn.__name__}: {type(e).__name__}: {e}"[:300])
    for fn, args in parts + [(flush_probe, (a.seconds,))]:
        t = threading.Thread(target=guarded, args=(fn, *args, res) if fn is not db_load else (fn, *args, res, name))
        t.start(); threads.append(t)
    for t in threads:
        t.join()
    c1 = cpu(); tot = c1[3] - c0[3] or 1
    t1 = throttle(cg); per = t1["nr_periods"] - t0["nr_periods"]
    d1 = throttle(dbcg); dper = d1["nr_periods"] - d0["nr_periods"]
    res["db_cpu_throttle"] = {"periods": dper, "throttled": d1["nr_throttled"] - d0["nr_throttled"],
                              "throttled_pct": round(100 * (d1["nr_throttled"] - d0["nr_throttled"]) / dper, 1) if dper else None,
                              "throttled_s": round((d1["throttled_usec"] - d0["throttled_usec"]) / 1e6, 2)}
    res["app_cpu_throttle"] = {"periods": per, "throttled": t1["nr_throttled"] - t0["nr_throttled"],
                               "throttled_pct": round(100 * (t1["nr_throttled"] - t0["nr_throttled"]) / per, 1) if per else None,
                               "throttled_s": round((t1["throttled_usec"] - t0["throttled_usec"]) / 1e6, 2)}
    res["cpu_busy_pct"] = round(100 * (c1[0] - c0[0]) / tot, 1)
    res["steal_pct"] = round(100 * (c1[2] - c0[2]) / tot, 2)
    print(json.dumps(res), flush=True)
    return res


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("out"); ap.add_argument("--seconds", type=int, default=60)
    ap.add_argument("--rps", type=float, default=80); ap.add_argument("--tps", type=int, default=300)
    ap.add_argument("--host", default="hello.poc.test"); ap.add_argument("--scale", type=int, default=20)
    a = ap.parse_args()
    if sh(["docker", "inspect", C]).returncode == 0:
        sys.exit(f"{C} exists already: refusing to touch it")
    out = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "seconds": a.seconds, "rps": a.rps, "tps": a.tps,
           "app_mix": "80% GET / + 20% GET /cpu?sec=0.01", "db": f"pgbench TPC-B-like, scale {a.scale}, 8 clients, fixed rate",
           "phases": []}
    try:
        r = sh(["pctl", "--json", "service", "create", "postgres", SVC, "--memory", "1g"])
        if r.returncode:
            sys.exit((r.stderr or r.stdout)[-300:])
        sh(["docker", "exec", "-u", "postgres", C, "psql", "-qc", "create database bench"], check=True)
        sh(["docker", "exec", "-u", "postgres", C, "pgbench", "-i", "-q", "-s", str(a.scale), "bench"], check=True)
        out["settings"] = sh(["docker", "exec", "-u", "postgres", C, "psql", "-qtAXc",
                              "select string_agg(name||'='||setting, ' ') from pg_settings where name in "
                              "('fsync','synchronous_commit','full_page_writes','shared_buffers','data_checksums')"]).stdout.strip()
        app = (app_load, (a.host, a.rps, a.seconds, 0.2)); db = (db_load, (a.tps, a.seconds)); dump = (dump_loop, (a.seconds, 6))
        # the probe file is written once first: WAL lands on already-written blocks (wal_init_zero, recycled
        # segments), and a first write into fresh or preallocated blocks costs 2-6x more per flush on ext4
        sh(["dd", "if=/dev/zero", f"of={FIO}", "bs=1M", "count=32", "conv=fsync"])
        out["phases"].append(phase("idle (probe only)", a, []))
        out["phases"].append(phase("app, plain pages only", a, [(app_load, (a.host, a.rps, a.seconds, 0.0))]))
        out["phases"].append(phase("app alone", a, [app]))
        out["phases"].append(phase("database alone", a, [db]))
        out["phases"].append(phase("app + database", a, [app, db]))
        out["phases"].append(phase("app + database + backup dump (-Z 6, as pctl backs up today)", a, [app, db, dump]))
        out["phases"].append(phase("app + database + backup dump (-Z 0, compression outside the database)", a,
                                   [app, db, (dump_loop, (a.seconds, 0))]))
    finally:
        sh(["pctl", "service", "delete", SVC, "--confirm", SVC])      # container, network, state; keeps the volume
        if sh(["docker", "inspect", C]).returncode == 0:
            sh(["docker", "rm", "-f", C])
        sh(["docker", "volume", "rm", f"{C}-data"])                     # benchmark data only
        sh(["rm", "-f", FIO])
        with open(a.out, "w") as fh:
            json.dump(out, fh, indent=1)


if __name__ == "__main__":
    main()
