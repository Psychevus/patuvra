#!/usr/bin/env python3
"""How steady is this disk's flush latency over time? (the WAL commit path of every database here)

    host/flush-series.py OUT.jsonl [--samples 48] [--every 60] [--seconds 10]

Each sample: 8k writes + fdatasync at queue depth 1 for --seconds (fio, a 64 MiB file in /var/tmp),
recording the flush latency distribution, plus what else the disk and CPU were doing during the sample
(other I/O completed, CPU steal and iowait), so variability can be told apart from our own load.
Measures only: never tunes anything. About 4 MB written per sample. Root, on the host.
"""
import argparse, json, os, subprocess, sys, time

FIO = "/var/tmp/paas-flush-series.fio"


def disk_ops(dev="vda"):
    for l in open("/proc/diskstats"):
        p = l.split()
        if p[2] == dev:
            return int(p[3]) + int(p[7]), int(p[12])        # reads+writes completed, io ticks (ms)
    return 0, 0


def cpu():
    v = [int(x) for x in open("/proc/stat").readline().split()[1:]]
    return v[4], v[7], sum(v)                              # iowait, steal, total


def sample(seconds):
    o0, t0 = disk_ops(); c0 = cpu(); w0 = time.time()
    r = subprocess.run(["fio", "--name=flush", f"--filename={FIO}", "--size=64M", "--rw=write", "--bs=8k",
                        "--iodepth=1", "--ioengine=sync", "--fdatasync=1", f"--runtime={seconds}", "--time_based",
                        "--percentile_list=50:90:99:99.9:100", "--output-format=json"], capture_output=True, text=True)
    o1, t1 = disk_ops(); c1 = cpu(); w1 = time.time()
    j = json.loads(r.stdout)["jobs"][0]
    sync = j["sync"]["lat_ns"]
    pc = sync.get("percentile") or {}
    g = lambda k: round(pc.get(k, 0) / 1e6, 3)          # noqa: E731
    n = sync.get("N") or j["write"]["total_ios"]
    tot = c1[2] - c0[2] or 1
    return {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(w0)), "flushes": n,
            "p50_ms": g("50.000000"), "p90_ms": g("90.000000"), "p99_ms": g("99.000000"),
            "p999_ms": g("99.900000"), "max_ms": g("100.000000"), "mean_ms": round(sync["mean"] / 1e6, 3),
            "disk_ops": o1 - o0,          # ours (writes and their journal commits) and everyone else's
            "disk_busy_pct": round(100 * (t1 - t0) / ((w1 - w0) * 1000), 1),
            "iowait_pct": round(100 * (c1[0] - c0[0]) / tot, 2), "steal_pct": round(100 * (c1[1] - c0[1]) / tot, 2),
            "load1": os.getloadavg()[0]}


def main():
    a = argparse.ArgumentParser(); a.add_argument("out"); a.add_argument("--samples", type=int, default=48)
    a.add_argument("--every", type=float, default=60); a.add_argument("--seconds", type=int, default=10)
    o = a.parse_args()
    try:
        for i in range(o.samples):
            t = time.time()
            s = sample(o.seconds)
            with open(o.out, "a") as fh:
                fh.write(json.dumps(s) + "\n")
            print(f"{s['ts']} p50 {s['p50_ms']} p99 {s['p99_ms']} p99.9 {s['p999_ms']} max {s['max_ms']} ms  "
                  f"disk_ops {s['disk_ops']} steal {s['steal_pct']}%", flush=True)
            if i + 1 < o.samples:
                time.sleep(max(0, o.every - (time.time() - t)))
    finally:
        if os.path.exists(FIO):
            os.unlink(FIO)


if __name__ == "__main__":
    sys.exit(main())
