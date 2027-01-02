#!/usr/bin/env python3
"""How long a point-in-time recovery takes as the data grows, with a real PostgreSQL and real WAL (P-BENCH).

    sudo python3 tools/bench/pitr_restore.py [--sizes 64,256,1024] [--memory 512m] [--image REF] [--budget FILE] [--out FILE]

The service is laid out as tests/realistic/pitr_e2e.py lays it out (as `pctl service create postgres` does). The
sizes add up: for each size S, S more MiB of table data are written (about 1 KiB per row, hex text that compresses
about 2:1), so the table holds total_mib after the step:

  replay   S MiB written after the newest base backup, then a restore to just after the write: the time is WAL
           replay of wal_mib (pitr.restore's own seconds_to_recover: extract the base, replay to the target, promote)
  base     a new base backup holding all total_mib, then a restore to just after it: the time is mostly extracting
           the base (base_mib compressed)

One JSON line per restore: {"case", "mib", "seconds", "wal_mib", "base_mib", "rows"}; then one line about the
machine. The restored row count is checked against the rows written, so a fast wrong restore cannot pass. Numbers
are from the machine it runs on (a sandbox is not the production server); the file says where it was taken. With --budget a restore that took longer
than pitr_restore_s fails (release/routine-budget.json; the limit is for --sizes 64,256).
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import pctl  # noqa: E402
import pitr  # noqa: E402
import services as svc  # noqa: E402

NAME = "pitrbench"
_real_run = pctl.run


def run(args, **kw):            # json-file instead of journald (no journald in a container); nothing else changes
    a = list(args)
    if a[:2] == ["docker", "run"] and "--log-driver" in a:
        i = a.index("--log-driver")
        a[i + 1] = "json-file"
        if "--log-opt" in a:
            j = a.index("--log-opt")
            del a[j:j + 2]
    return _real_run(a, **kw)


pctl.run = run


def sh(*a, **k):
    return subprocess.run(list(a), capture_output=True, text=True, **k)


def cleanup():
    for c in (svc.container(NAME), f"paas-svc-{NAME}-pitr"):
        sh("docker", "rm", "-f", c)
    for v in sh("docker", "volume", "ls", "-q", "--filter", f"label=paas.service-name={NAME}").stdout.split():
        sh("docker", "volume", "rm", "-f", v)
    sh("docker", "network", "rm", f"paas-svc-{NAME}")


def du_mib(path: str) -> float:
    return round(int(sh("du", "-sb", path).stdout.split()[0]) / 2**20, 1)


def judge(lines: list[dict], budget: dict) -> dict:
    limit, got = budget["pitr_restore_s"], [x["seconds"] for x in lines if "case" in x]
    return {"limit_s": limit, "slowest_s": max(got, default=None), "ok": bool(got) and max(got) <= limit}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", default="64,256,1024")
    ap.add_argument("--memory", default="512m")
    ap.add_argument("--image", default="mirror.gcr.io/library/postgres:17-alpine")
    ap.add_argument("--budget")
    ap.add_argument("--out")
    a = ap.parse_args()
    sizes = [int(x) for x in a.sizes.split(",")]
    digest = sh("docker", "image", "inspect", a.image, "--format", "{{index .RepoDigests 0}}").stdout.strip()
    svc.IMAGE_REPOS["postgres"] = digest.split("@")[0]       # pulled through a mirror: the record names the mirror
    image = a.image if "@" in a.image else f"{a.image}@{digest.split('@')[1]}"
    tmp = Path(tempfile.mkdtemp(prefix="paas-pitr-bench-"))
    conf = tmp / "platform.toml"
    conf.write_text(f'[platform]\nstate_dir = "{tmp}/state"\nrun_dir = "{tmp}/run"\nrepo_dir = "{tmp}/repo"\n'
                    'domain = "example.test"\nmemory_budget = "6g"\n')
    ctx = pctl.Ctx(conf)
    ctx.event = lambda kind, **kv: None
    cleanup()
    cat = svc.CATALOG["postgres"]
    subnet = "172.30.202.0/24"
    rec = {"name": NAME, "kind": "postgres", "image": image, "version": cat["version"], "major": cat["major"],
           "memory": a.memory, "cpus": 2.0, "network": f"paas-svc-{NAME}", "subnet": subnet, "ip": "172.30.202.10",
           "volume": f"paas-svc-{NAME}-data", "container": svc.container(NAME), "protected": True, "created": pctl.iso(),
           "by": "bench", "databases": {}, "mode": "store"}
    lines: list[dict] = []
    try:
        labels = ["--label", "paas.platform=true", "--label", "paas.stateful=postgres", "--label", f"paas.service-name={NAME}"]
        sh("docker", "network", "create", "--internal", "--subnet", subnet, *labels, rec["network"], check=True)
        sh("docker", "volume", "create", *labels, rec["volume"], check=True)
        sh("docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "-v",
           f"{rec['volume']}:/d", "--entrypoint", "chown", image, "70:70", "/d", check=True)
        init = ("set -e; initdb -D /var/lib/postgresql/data -U postgres --auth-local=trust --auth-host=scram-sha-256 "
                "--pwfile=/dev/stdin -E UTF8 --no-locale --data-checksums >/dev/null; "
                "printf '%s' \"$HBA\" > /var/lib/postgresql/data/pg_hba.conf")
        sh("docker", "run", "--rm", "-i", "--network", "none", "--user", "70:70", "--cap-drop", "ALL", "-e",
           f"HBA={svc.PG_HBA}", "-v", f"{rec['volume']}:{cat['data']}", "--entrypoint", "sh", image, "-c", init,
           input="adminpw\n", check=True)
        svc.save(pctl, ctx, rec)
        svc.start(pctl, ctx, NAME)
        X = lambda sql, db="postgres", timeout=3600: svc._exec(pctl, rec, f'SET search_path = "$user", public; {sql}', db=db, timeout=timeout)  # noqa: E731
        X('CREATE ROLE "app" LOGIN PASSWORD \'pw\'; CREATE DATABASE "app" OWNER "app";')
        cur = svc.load(ctx, NAME)
        cur["databases"]["app"] = {"role": "app", "created": pctl.iso(), "checks": []}
        svc.save(pctl, ctx, cur)
        pitr.enable(svc, pctl, ctx, NAME, keep_days=7, who="bench")
        rec = svc.load(ctx, NAME)
        X('SET ROLE "app"; CREATE TABLE blob (id bigint PRIMARY KEY, body text NOT NULL);', db="app")
        root = pitr._mount(pctl, rec)
        rows = 0

        def archived_to_now() -> dt.datetime:
            time.sleep(1.2)
            t = dt.datetime.now(dt.timezone.utc)
            time.sleep(1.2)
            X("CREATE TABLE IF NOT EXISTS bench_tick (t timestamptz); INSERT INTO bench_tick VALUES (now());")
            n0 = json.loads(X(pitr.ARCHIVER_SQL).strip())["archived"]
            X("SELECT pg_switch_wal();")
            for _ in range(600):
                if json.loads(X(pitr.ARCHIVER_SQL).strip())["archived"] > n0:
                    break
                time.sleep(1)
            return t

        def restored_rows(target: dt.datetime) -> tuple[float, int]:
            r = pitr.restore(svc, pctl, ctx, NAME, pitr.iso(target), who="bench", timeout=6 * 3600)
            return r["seconds_to_recover"], r["databases"]["app"]["rows"]

        for mib in sizes:
            n = mib * 1024                                         # ~1 KiB per row
            wal0 = du_mib(f"{root}/{pitr.ARCHIVE_DIR}")
            X(f'SET ROLE "app"; INSERT INTO blob SELECT g, (SELECT string_agg(md5(g::text || i::text), \'\') '
              f'FROM generate_series(1, 32) i) FROM generate_series({rows + 1}, {rows + n}) g;', db="app")
            rows += n
            t = archived_to_now()
            wal = round(du_mib(f"{root}/{pitr.ARCHIVE_DIR}") - wal0, 1)
            base_before = pitr.bases(root)[-1]
            secs, got = restored_rows(t)
            lines.append({"case": "replay", "mib": mib, "total_mib": round(rows / 1024), "seconds": secs, "wal_mib": wal,
                          "base_mib": du_mib(f"{root}/{pitr.BASE_DIR}/{base_before['id']}"), "rows": got,
                          "rows_ok": got == rows})
            print(json.dumps(lines[-1]), flush=True)
            pitr.base_backup(svc, pctl, ctx, NAME)
            t = archived_to_now()
            b = pitr.bases(root)[-1]
            secs, got = restored_rows(t)
            lines.append({"case": "base", "mib": mib, "total_mib": round(rows / 1024), "seconds": secs, "base_mib": du_mib(f"{root}/{pitr.BASE_DIR}/{b['id']}"),
                          "rows": got, "rows_ok": got == rows})
            print(json.dumps(lines[-1]), flush=True)
        cpu = next((ln.split(":", 1)[1].strip() for ln in Path("/proc/cpuinfo").read_text().splitlines()
                    if ln.startswith("model name")), platform.processor())
        lines.append({"machine": {"cpus": os.cpu_count(), "cpu": cpu, "kernel": platform.release(),
                                  "docker": sh("docker", "version", "-f", "{{.Server.Version}}").stdout.strip(),
                                  "postgres": image.split("@")[0].rsplit(":", 1)[1], "engine_memory": a.memory},
                      "when": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
        print(json.dumps(lines[-1]), flush=True)
    finally:
        cleanup()
    if a.budget:
        lines.append({"budget": judge(lines, json.loads(Path(a.budget).read_text()))})
        print(json.dumps(lines[-1]), flush=True)
    if a.out:
        one = json.dumps({"tool": "tools/bench/pitr_restore.py", "lines": lines}, indent=1) + "\n"          # for the gate's evidence
        Path(a.out).write_text(one if a.out.endswith(".json") else "".join(json.dumps(x) + "\n" for x in lines))
    return 0 if all(x.get("rows_ok", True) for x in lines) and (not a.budget or lines[-1]["budget"]["ok"]) else 1


if __name__ == "__main__":
    sys.exit(main())
