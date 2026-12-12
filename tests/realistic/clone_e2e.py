#!/usr/bin/env python3
"""Environment cloning with its data against a real Docker daemon and a real PostgreSQL (docs/environments.md).

    sudo python3 tests/realistic/clone_e2e.py [--busybox REF] [--postgres REF]

What it proves, one line of JSON per check and exit 1 on any failure:
  fresh       ensure_volume says whether it created the volume now (only a new volume is ever seeded)
  volume      seed_volume copies the source environment's volume: contents, owners, modes, a symlink as a symlink
              (never followed out of the volume), nested folders
  not-empty   a volume that already holds files is never seeded
  owner       a source volume labelled for another app is refused
  database    seed_copy fills a regular environment's database created just now: rows, sequences, the new role owns
              every table and the source's role owns nothing there
  tables      a target database that already holds tables is refused, and it is left as it was
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import pctl  # noqa: E402
import services as svc  # noqa: E402

RESULTS: list[dict] = []


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1]), flush=True)


def sh(*a, **k):
    return subprocess.run(list(a), capture_output=True, text=True, **k)


def volumes(bb: str) -> None:
    app = "clonee2e"
    src, dst, other = (pctl.vol_name(app, "production", "media"), pctl.vol_name(app, "staging", "media"),
                       pctl.vol_name("someone", "production", "media"))
    for v in (src, dst, other, pctl.vol_name(app, "qa", "media")):
        sh("docker", "volume", "rm", "-f", v)
    try:
        pctl.ensure_volume(src, {"paas.app": app, "paas.env": "production"})
        sh("docker", "run", "--rm", "--network", "none", "-v", f"{src}:/v", bb, "sh", "-c",
           "mkdir -p /v/a/b && echo hello > /v/a/b/c.txt && chown 10001:10001 /v/a/b/c.txt && chmod 640 /v/a/b/c.txt"
           " && ln -s /etc/shadow /v/link && dd if=/dev/zero of=/v/big bs=1M count=3 2>/dev/null", check=True)
        first = pctl.ensure_volume(dst, {"paas.app": app, "paas.env": "staging"})
        again = pctl.ensure_volume(dst, {"paas.app": app, "paas.env": "staging"})
        check("fresh", first is True and again is False)
        r = pctl.seed_volume(app, "production", "staging", "media")
        out = sh("docker", "run", "--rm", "--network", "none", "-v", f"{dst}:/v:ro", bb, "sh", "-c",
                 "cat /v/a/b/c.txt; stat -c '%u:%g %a' /v/a/b/c.txt; readlink /v/link; [ -L /v/link ] && echo L;"
                 " stat -c %s /v/big").stdout.split("\n")
        check("volume", out[:5] == ["hello", "10001:10001 640", "/etc/shadow", "L", str(3 << 20)] and r["bytes"] >= 3 << 20,
              got=out[:5], seeded=r)
        try:
            pctl.seed_volume(app, "production", "staging", "media")
            check("not-empty", False)
        except pctl.PctlError as e:
            check("not-empty", "not empty" in str(e), error=str(e))
        pctl.ensure_volume(other, {"paas.app": "someone", "paas.env": "production"})
        sh("docker", "volume", "rm", "-f", src)
        sh("docker", "volume", "create", "--label", "paas.app=someone", "--label", "paas.env=production", src, check=True)
        pctl.ensure_volume(pctl.vol_name(app, "qa", "media"), {"paas.app": app, "paas.env": "qa"})
        try:
            pctl.seed_volume(app, "production", "qa", "media")
            check("owner", False)
        except pctl.PctlError as e:
            check("owner", "belongs to someone/production" in str(e), error=str(e))
    finally:
        for v in (src, dst, other, pctl.vol_name(app, "qa", "media")):
            sh("docker", "volume", "rm", "-f", v)


def database(pg: str) -> None:
    name = "paas-clone-e2e-pg"
    sh("docker", "rm", "-f", name)
    sh("docker", "run", "-d", "--name", name, "--network", "none", "-e", "POSTGRES_PASSWORD=x", pg, check=True)
    s = {"name": "e2e", "container": name, "kind": "postgres"}
    try:
        for _ in range(60):
            if sh("docker", "exec", name, "pg_isready", "-U", "postgres").returncode == 0 and \
                    sh("docker", "exec", name, "psql", "-U", "postgres", "-c", "select 1").returncode == 0:
                break
            time.sleep(1)
        X = lambda sql, db="postgres": svc._exec(pctl, s, sql, db=db)  # noqa: E731
        X('CREATE ROLE "shop_production" LOGIN; CREATE DATABASE "shop_production" OWNER "shop_production";')
        X('SET ROLE "shop_production"; CREATE TABLE orders (id serial PRIMARY KEY, total int NOT NULL);'
          'INSERT INTO orders (total) SELECT g FROM generate_series(1, 500) g; CREATE SCHEMA billing;'
          'CREATE TABLE billing.invoices (id int, note text); INSERT INTO billing.invoices VALUES (1, $$a'
          "'quote$$);", db="shop_production")
        X('CREATE ROLE "shop_staging" LOGIN; CREATE DATABASE "shop_staging" OWNER "shop_staging";')
        r = svc.seed_copy(pctl, s, "shop_production", "shop_staging", "shop_staging", fresh=True)
        rows = X("SELECT count(*), sum(total) FROM orders", db="shop_staging").strip()
        seq = X("SELECT nextval('orders_id_seq')", db="shop_staging").strip()
        owners = X("SELECT DISTINCT tableowner FROM pg_tables WHERE schemaname IN ('public','billing')", db="shop_staging").split()
        inv = X("SELECT note FROM billing.invoices", db="shop_staging").strip()
        check("database", rows == "500\t125250" and seq == "501" and owners == ["shop_staging"] and inv == "a'quote",
              rows=rows, seq=seq, owners=owners, invoice=inv, seeded=r)
        X('CREATE ROLE "shop_qa" LOGIN; CREATE DATABASE "shop_qa" OWNER "shop_qa";')
        X('SET ROLE "shop_qa"; CREATE TABLE kept (x int); INSERT INTO kept VALUES (7);', db="shop_qa")
        try:
            svc.seed_copy(pctl, s, "shop_production", "shop_qa", "shop_qa", fresh=True)
            check("tables", False)
        except svc.ServiceError as e:
            left = X("SELECT x FROM kept", db="shop_qa").strip()
            has_orders = X("SELECT to_regclass('orders') IS NOT NULL", db="shop_qa").strip()
            check("tables", "already holds tables" in str(e) and left == "7" and has_orders == "f", error=str(e))
    finally:
        sh("docker", "rm", "-f", name)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--busybox", default="mirror.gcr.io/library/busybox:1.37")
    ap.add_argument("--postgres", default="mirror.gcr.io/library/postgres:17-alpine")
    a = ap.parse_args()
    volumes(a.busybox)
    database(a.postgres)
    bad = [r["check"] for r in RESULTS if not r["ok"]]
    print(json.dumps({"passed": len(RESULTS) - len(bad), "failed": bad}))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
