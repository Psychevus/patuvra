#!/usr/bin/env python3
"""R11-19 against a real PostgreSQL: one app's paas.toml naming another app's database (docs/services.md).

    sudo python3 tests/realistic/binding_owner_e2e.py [--postgres REF]

Root's own binding code (services.ensure_binding, seed_copy, the platform's SQL) runs against a real engine; only
the sealing of role passwords is replaced by a fixed password, so the test can sign in as each role over TCP the way
an app does. The bindings are rendered from paas.toml tables by the real parser. One line of JSON per check, exit 1
on any failure:
  own          shop binds its own database: created, owned by shop's role, closed to PUBLIC
  seed-own     shop's preview starts as a copy of shop's production (its own app): the rows are there
  connect      blog's paas.toml says `database = "shop"`: blog's role is refused shop's production database (it
               cannot connect), and the service record still says the database is shop's
  seed-other   blog's preview says `database = "shop"`, `seed = "production"`: no copy of shop's production is made
               for blog (no database shop_pr_9, nothing granted)
On 0.23.0 connect and seed-other fail: blog's role connects to shop's production database, and blog's preview holds
all of shop's rows in a database blog's role owns.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(ROOT / "tests" / "unit"))
import pctl  # noqa: E402
import services as svc  # noqa: E402
from svcrec import full  # noqa: E402

RESULTS: list[dict] = []
PW = "binding-owner-e2e"


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1]), flush=True)


def sh(*a, **k):
    return subprocess.run(list(a), capture_output=True, text=True, **k)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--postgres", default="mirror.gcr.io/library/postgres:17-alpine")
    a = ap.parse_args()
    service = "bindowne2e"
    name = svc.container(service)                 # the record must name the container its name gives (R7-3)
    sh("docker", "rm", "-f", "-v", name)
    # the platform's pg_hba: the superuser never over the network, every other role with a password
    sh("docker", "run", "-d", "--name", name, "--network", "none", "-e", "POSTGRES_PASSWORD=x", a.postgres, check=True)
    tmp = Path(tempfile.mkdtemp(prefix="paas-bindown-e2e-"))

    class Ctx:
        state = tmp / "state"
        p = {"age_identity": str(tmp / "etc" / "keys" / "host.agekey")}
    Ctx.state.mkdir()
    try:
        for _ in range(60):
            if sh("docker", "exec", name, "pg_isready", "-U", "postgres").returncode == 0 and \
                    sh("docker", "exec", name, "psql", "-U", "postgres", "-c", "select 1").returncode == 0:
                break
            time.sleep(1)
        sh("docker", "exec", name, "sh", "-c", f"printf '%s' '{svc.PG_HBA}' > /var/lib/postgresql/data/pg_hba.conf", check=True)
        sh("docker", "exec", name, "psql", "-U", "postgres", "-c", "SELECT pg_reload_conf()", check=True)
        svc.save(pctl, Ctx, full({"name": service, "kind": "postgres", "memory": "256m", "databases": {}}))
        svc._seal = lambda p, ctx, path, value: None                 # the role passwords: fixed, to sign in below
        svc._open = lambda p, ctx, path: PW
        s = svc.load(Ctx, service)
        X = lambda sql, db="postgres": svc._exec(pctl, s, f'SET search_path = "$user", public; {sql}', db=db)  # noqa: E731

        def as_role(role, db, sql="SELECT 1"):
            r = sh("docker", "exec", "-e", f"PGPASSWORD={PW}", name, "psql", "-X", "-tA", "-h", "127.0.0.1", "-U", role,
                   "-d", db, "-c", sql)
            return r.returncode, (r.stdout.strip() or r.stderr.strip())[-200:]

        def bind(app, env, table, preview=False, env_seed=None):
            out, bad = svc.parse_bindings({"DATABASE_URL": table}, app, env, preview, env_seed)
            assert not bad, bad
            try:
                return svc.ensure_binding(pctl, Ctx, out["DATABASE_URL"]), None
            except svc.ServiceError as e:
                return None, str(e)

        res, err = bind("shop", "production", {"service": service})
        X('CREATE TABLE orders (id serial PRIMARY KEY, total int NOT NULL); '
          'INSERT INTO orders (total) SELECT g FROM generate_series(1, 500) g; ALTER TABLE orders OWNER TO shop_production;',
          db="shop_production")
        owner = X("SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = 'shop_production'").strip()
        public = X("SELECT has_database_privilege('public', 'shop_production', 'CONNECT')").strip()
        rc, out = as_role("shop_production", "shop_production", "SELECT count(*) FROM orders")
        check("own", err is None and owner == "shop_production" and public == "f" and (rc, out) == (0, "500"),
              error=err, owner=owner, public_connect=public, as_shop=[rc, out])

        res, err = bind("shop", "pr-8", {"service": service, "kind": "postgres", "seed": "production"}, preview=True)
        rc, out = as_role("shop_pr_8", "shop_pr_8", "SELECT count(*) FROM orders")
        check("seed-own", err is None and (rc, out) == (0, "500"), error=err, as_preview=[rc, out])

        bind("blog", "production", {"service": service})                  # blog's own database first: it exists
        res, err = bind("blog", "production", {"service": service, "database": "shop"})
        rc, out = as_role("blog_production", "shop_production")
        rec = (svc.load(Ctx, service)["databases"].get("shop_production") or {}).get("role")
        check("connect", err is not None and rc != 0 and rec == "shop_production",
              error=err, blog_into_shop=[rc, out], recorded_role=rec)

        res, err = bind("blog", "pr-9", {"service": service, "kind": "postgres", "database": "shop", "seed": "production"},
                        preview=True)
        made = X("SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = 'shop_pr_9'").strip()
        rc, out = as_role("blog_pr_9", "shop_pr_9", "SELECT count(*) FROM orders") if made else (None, "no database")
        check("seed-other", err is not None and not made, error=err, shop_pr_9_owner=made or None, as_blog=[rc, out])
    finally:
        sh("docker", "rm", "-f", "-v", name)
        sh("rm", "-rf", str(tmp))
    bad = [r["check"] for r in RESULTS if not r["ok"]]
    print(json.dumps({"summary": f"{len(RESULTS) - len(bad)}/{len(RESULTS)} passed", "failed": bad}))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
