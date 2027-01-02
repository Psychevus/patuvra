"""Stateful services: databases, caches and stores of files as first-class infrastructure (PostgreSQL, MariaDB, Valkey, S3 buckets; what is
MariaDB's own: mariadb.py, a store's: objectstore.py).

Design (docs/services.md):
* A service is ONE dedicated engine instance: its own container, data volume and internal network
  (no egress, no published port, a fixed address chosen by the platform so apps never need Docker DNS).
  Its lifecycle is independent of app releases: blue/green switches never touch it.
* Single writer: a data volume is only ever mounted by its own service container (checked before every
  start; drills restore into a separate throw-away volume).
* Apps bind in paas.toml ([bindings.NAME] service = "..."): each app environment gets its own database
  and role (least privilege: CONNECT only to its database, no superuser), delivered like any secret -
  a file in /run/secrets (or, opt-in, an environment variable). Credentials are generated once and kept
  age-encrypted on disk, so the boot path can restore them without Docker.
* Backups are database-consistent logical dumps (pg_dump per database + roles; Valkey RDB; a store's files) streamed
  into the same encrypted restic repository as everything else. A drill restores the latest dump into an
  isolated instance and proves the data matches what was dumped (the content of each table, or of each file), with
  the time it took - recovery is measured, not assumed.
* Any moment of the last days can be had back of a PostgreSQL, MariaDB or Valkey service whose log is kept
  (pitr.py, binlog.py, aoflog.py): `archive_of`.
* Health is explained from the engine's own statistics, deterministically.
Not claimed: high availability or replication by the engines themselves (a warm standby: standby.py; see docs).
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import secrets
import sys
import tempfile
import time
from pathlib import Path
import bindparts
import clock
import fetching
import logshare
import lostdata
import making
import mariadb
import objectstore
import pgload
import pgrights
import redaction
import resticcmd  # noqa: E402
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees
import schemaproof  # noqa: E402
import svcrecord  # noqa: E402
import unittime  # noqa: E402

CATALOG = {   # pinned engines: (image by digest, version string); a minor update changes this table, and svcupdate.py brings it to the services there are
    "postgres": {"image": "docker.io/library/postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73",
                 "version": "17.12", "major": 17, "uid": 70, "port": 5432, "data": "/var/lib/postgresql/data",
                 "default_memory": "256m", "min_memory": "96m"},
    "valkey": {"image": "docker.io/valkey/valkey:8-alpine@sha256:9971099af41c36e887aabdfe22b80c0fe45df949163dfc9cb434febc57cfc3fc",
               "version": "8.1.12", "major": 8, "uid": 10079, "port": 6379, "data": "/data",
               "default_memory": "96m", "min_memory": "32m"},
    "mariadb": {"image": "docker.io/library/mariadb:12.3@sha256:b34e1f2b9d369e43e98f3345357ad009bbbe05ccba97c83f1ee616b6f614d021",
                "version": "12.3.4", "major": 12, "uid": 10080, "port": 3306, "data": "/data", "default_memory": "256m", "min_memory": "128m"},
    # buckets for files, over S3's protocol (objectstore.py)
    "s3": {"image": "docker.io/versity/versitygw:v1.12.0@sha256:6c597c8e9f7aa4ea25ebc1c414349949d1b385a08eac84705e1ec2a876bb8158",
           "version": "1.12.0", "major": 1, "uid": 10081, "port": 9000, "data": "/data", "default_memory": "128m", "min_memory": "64m"},
    # a Supabase-compatible data plane (engine + Auth + Data API + gateway + TLS) for ONE app environment;
    # images, uids and the restore procedure live in supabase.py. "memory" covers all of its containers.
    "supabase": {"image": "docker.io/supabase/postgres:17.6.1.136@sha256:f371b5f3f2ac0a05703f33d6e6134515fb2498cab708fb948a0aeb7481467c00",
                 "version": "17.6.1.136", "major": 17, "uid": 100, "port": 5432, "data": "/var/lib/postgresql/data",
                 "default_memory": "1g", "min_memory": "640m"},
}
NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,30}$")
ENVVAR_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,62}$")
# restore checks declared by an app: one read-only expression each, run as the app's role in drills only
CHECK_RE = re.compile(r"^\s*(SELECT|WITH)\b[^;]{1,494}$", re.I | re.S)
# A preview's own database and role end in _pr_<n> (role_name/parse_bindings map "pr-12" so); no other environment's
# can (environment names have no separators). Backups and the scheduled-job runner leave them out.
PREVIEW_DB_RE = re.compile(r"_pr_[0-9]{1,6}$")
SEED_ENV_RE = re.compile(r"^[a-z][a-z0-9]{0,15}$")
SCHEMES = {"postgres": re.compile(r"postgres(ql)?"), "mariadb": re.compile(r"mysql2?|mariadb|(mysql|mariadb)\+[a-z][a-z0-9]{1,15}")}
SCHEME_WORDS = {"postgres": "postgres or postgresql", "mariadb": "mysql, mariadb, mysql2 or mysql+DRIVER (SQLAlchemy's mysql+pymysql)"}
DATABASES = ("postgres", "mariadb")          # the kinds that give each app environment a database and a login of its own
PER_PREVIEW = (*DATABASES, "s3")             # what a preview may bind: it gets something of its own, which goes with it
SUBNET_BASE = "172.30"          # service networks are carved from the top of the platform's pool (255 down)


class ServiceError(Exception):
    pass


class Session(pgrights.Session):
    Error = ServiceError


# --------------------------------------------------------------------------- pure helpers (unit-tested)

def mb(p, size) -> int:
    return int(p.parse_size(size) // (1024 * 1024))


def pg_settings(memory_mb: int, planner: dict | None = None) -> dict:
    """Engine sizing from the service's memory budget (the container limit). Conservative: Postgres
    must never be OOM-killed inside its own budget (shared buffers + per-connection work memory).
    `planner`: settings derived from the measured host profile (random_page_cost, effective_io_concurrency,
    maintenance_io_concurrency; hostprofile.pg_hints). They change query plans, never durability."""
    shared = max(32, memory_mb // 4)
    conns = max(20, min(100, memory_mb // 6))
    work = max(1, (memory_mb // 4) // conns)
    return {"shared_buffers": f"{shared}MB", "effective_cache_size": f"{max(64, int(memory_mb * 0.6))}MB",
            "work_mem": f"{work}MB", "maintenance_work_mem": f"{max(16, memory_mb // 16)}MB",
            "max_connections": str(conns), "max_wal_size": "512MB", "wal_level": "replica",
            "shared_preload_libraries": "pg_stat_statements,auto_explain", "pg_stat_statements.track": "top",
            "auto_explain.log_min_duration": "2000", "auto_explain.log_format": "json",
            # an open transaction or an abandoned replication slot must never fill the disk
            "idle_in_transaction_session_timeout": "600000", "max_slot_wal_keep_size": "1024MB",
            "track_io_timing": "on", "log_min_duration_statement": "500", "log_checkpoints": "on",
            "password_encryption": "scram-sha-256", "listen_addresses": "*",
            **{k: str(v) for k, v in (planner or {}).items() if k in PLANNER_KEYS}}


PLANNER_KEYS = ("random_page_cost", "effective_io_concurrency", "maintenance_io_concurrency")


PG_HBA = """# managed by the platform: the superuser can never log in over the network
local   replication postgres              trust
local   all       all                     trust
host    all       postgres  0.0.0.0/0     reject
host    all       postgres  ::/0          reject
host    all       all       0.0.0.0/0     scram-sha-256
host    all       all       ::/0          scram-sha-256
"""


def role_name(app: str, env: str) -> str:
    return re.sub(r"[^a-z0-9_]", "_", f"{app}_{env}")[:60]


def effective_bindings(paas: dict, envc: dict) -> tuple[dict, list[str]]:
    """App-wide [bindings.NAME] plus [env.<env>.bindings.NAME], the latter replacing a same-named app-wide one.
    A data plane that belongs to one environment (kind supabase) is bound per environment this way. The env
    block's table is taken out of the environment config, so releases that do not use it keep their ids."""
    raw = dict(paas.get("bindings") or {})
    per_env = envc.pop("bindings", None)
    if envc.get("preview"):
        raw = {}                 # a preview binds only what [env.preview.bindings] declares, never the app-wide data
    if per_env is None:
        return raw, []
    if not isinstance(per_env, dict):
        return raw, ["env bindings must be a table of [env.<env>.bindings.NAME]"]
    raw.update(per_env)
    return raw, []


def parse_bindings(raw, app: str, env: str, preview: bool, env_seed: str | None = None) -> tuple[dict, list[str]]:
    """paas.toml [bindings.NAME] -> ({NAME: {...}}, violations).
    A preview binds PostgreSQL or MariaDB only, and always a database of its own (<db>_pr_<n>, role <app>_pr_<n>): never another
    environment's data plane or database. `seed = "<env>"` starts it as a copy of that environment's database of the
    same binding (seed_copy); without it the preview's database starts empty. A regular environment with
    `seed = "<env>"` ([env.<env>], env_seed) starts each new database the same way, from its own app's
    database of that environment in the same service."""
    out, bad = {}, []
    if not raw:
        return out, bad
    if not isinstance(raw, dict):
        return {}, ["bindings must be a table of [bindings.NAME]"]
    for name, b in raw.items():
        if not ENVVAR_RE.match(str(name)):
            bad.append(f"binding {name!r}: name must be an environment variable name (A-Z, 0-9, _)")
            continue
        if not isinstance(b, dict) or not NAME_RE.match(str(b.get("service", ""))):
            bad.append(f"binding {name}: 'service' must name a stateful service")
            continue
        extra = set(b) - {"service", "kind", "database", "inject", "checks", "outputs", "seed", "scheme"} - ({"bucket"} if b.get("kind") == "s3" else set())
        if extra:
            bad.append(f"binding {name}: unknown keys {sorted(extra)}")
        may = [k for k in SCHEMES if b.get("kind") in (None, k, *(("supabase",) if k == "postgres" else ()))]
        if "scheme" in b and not any(isinstance(b["scheme"], str) and SCHEMES[k].fullmatch(b["scheme"]) for k in may):
            bad.append(f"binding {name}: scheme is how the address of a database begins: " + "; ".join(f"{k}: {SCHEME_WORDS[k]}" for k in may or SCHEMES))
        if preview and b.get("kind") not in PER_PREVIEW:
            bad.append(f"binding {name}: a preview binds a database or a bucket only (kind = \"postgres\", \"mariadb\" or \"s3\"), one of its own")
            continue
        seed = b.get("seed")
        if seed is not None and b.get("kind") == "s3":
            bad.append(f"binding {name}: seed copies a database; a preview's bucket starts empty")
            seed = None
        if seed is not None and (not preview or not isinstance(seed, str) or not SEED_ENV_RE.match(seed)):
            bad.append(f"binding {name}: seed names the environment whose database a preview starts from, and only a "
                       "preview binding ([env.preview.bindings.NAME]) may have it")
            seed = None
        inject = b.get("inject", "file")
        if inject not in ("file", "env"):
            bad.append(f"binding {name}: inject must be 'file' or 'env'")
        # the default comes from the app name, which may hold '-' (database names may not): mapped like the role name.
        # An explicit `database` is checked as written.
        db = str(b.get("database") or re.sub(r"[^a-z0-9_]", "_", app))
        if "bucket" in b and b.get("kind") == "s3":
            if "database" in b or not re.fullmatch(r"[a-z][a-z0-9-]{0,40}", str(b["bucket"])):
                bad.append(f"binding {name}: bucket is a name of lowercase letters, digits and '-' (its environment is added to it: {app}-{env})")
                continue
            db = str(b["bucket"]).replace("-", "_")
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,40}", db):
            bad.append(f"binding {name}: invalid database name {db!r}")
        checks = b.get("checks") or []
        if not isinstance(checks, list) or len(checks) > 10 or not all(isinstance(c, str) and CHECK_RE.match(c) for c in checks):
            bad.append(f"binding {name}: checks must be up to 10 single SELECT expressions (no ';', at most 500 characters)")
            checks = []
        out[name] = {"service": b["service"], "kind": b.get("kind"), "inject": inject,
                     # always environment-scoped: staging and production can never share a database
                     "database": f"{db}_{re.sub(r'[^a-z0-9_]', '_', env)}"[:60], "role": role_name(app, env)}
        if checks:                                     # only when declared: keeps existing release ids unchanged
            out[name]["checks"] = checks
        if "scheme" in b:
            out[name]["scheme"] = b["scheme"]
        if seed:
            out[name]["seed"] = f"{db}_{seed}"[:60]
        elif env_seed and not preview and b.get("kind") in (None, *DATABASES):
            out[name]["seed"] = f"{db}_{env_seed}"[:60]
        if b.get("kind") == "s3":
            if "outputs" in b:
                out[name]["outputs"], obad = objectstore.parse_outputs(name, b["outputs"])
                bad += obad
        elif bindparts.asked(b):
            out[name]["outputs"], obad = bindparts.parse(name, b["outputs"])
            bad += obad
        elif b.get("kind") == "supabase" or "outputs" in b:
            import supabase as _sb
            outs, obad = _sb.parse_outputs(name, b.get("outputs"))
            bad += obad
            out[name]["outputs"] = outs
    return out, bad


def connection_url(kind: str, ip: str, role: str, password: str, database: str) -> str:
    if kind == "postgres":
        return f"postgres://{role}:{password}@{ip}:5432/{database}?sslmode=disable"
    if kind == "mariadb":
        return mariadb.url(ip, role, password, database)
    return f"redis://{role}:{password}@{ip}:6379/0"


def begins_with(url: str, binding: dict) -> str:
    """The address as its binding wants it to begin. Both spellings of PostgreSQL's are its own, but SQLAlchemy has refused `postgres://` since 1.4; and
    apps that turn that one into another themselves would no longer do it, so it stays what a binding without a word about it gets (R14-361). MariaDB's
    begins with the name of the driver in half of the frameworks there are."""
    scheme, sep, rest = url.partition("://")
    want = binding.get("scheme")
    return f"{want}://{rest}" if sep and isinstance(want, str) and any(r.fullmatch(want) and r.fullmatch(scheme) for r in SCHEMES.values()) else url


def valkey_acl(users: dict[str, str]) -> str:
    """users: name -> password. Hashed (sha256) in the file; the default user is disabled."""
    lines = ["user default off"]
    for name, pw in sorted(users.items()):
        perms = "~* &* +@all" if name == "paas-admin" else "~* &* +@all -@dangerous"
        lines.append(f"user {name} on #{hashlib.sha256(pw.encode()).hexdigest()} {perms}")
    return "\n".join(lines) + "\n"


def used_subnets(p) -> set[str]:
    used = set()
    for n in p.run(["docker", "network", "ls", "-q"]).stdout.split():
        info = json.loads(p.run(["docker", "network", "inspect", n]).stdout)[0]
        used |= {c.get("Subnet") for c in (info.get("IPAM", {}).get("Config") or [])}
    return used


def taken_subnets(p, ctx, but: str = "") -> set[str]:
    """What another service may not get: the networks there are, and those that a record names. `docker network prune` takes that of a
    service that is stopped; up to 0.26 a new one got its addresses then, and it could never be started again."""
    named = {n for s in all_services(ctx) if s["name"] != but for n in (s.get("subnet"), (s.get("public") or {}).get("subnet")) if n}
    return used_subnets(p) | named


def pick_subnet(used: set[str]) -> str:
    for third in range(255, 223, -1):
        cidr = f"{SUBNET_BASE}.{third}.0/24"
        if cidr not in used:
            return cidr
    raise ServiceError("no free service subnet left (32 services per host)")


def index_suggestion(table: str, queries: list[dict]) -> dict | None:
    """From normalised query texts (pg_stat_statements), the column a sequentially scanned table is filtered
    on most - weighted by total time - and the index that would serve it. Deterministic and explainable."""
    name = table.split(".")[-1].strip('"')
    pat = re.compile(rf"\bFROM\s+(?:\w+\.)?\"?{re.escape(name)}\"?\b(?:\s+(?:AS\s+)?\w+)?\s+WHERE\s+(?:\w+\.)?\"?(\w+)\"?\s*(?:=|IN\b|<|>|BETWEEN\b)",
                     re.I)
    score: dict[str, list] = {}
    for q in queries:
        m = pat.search(q.get("query", ""))
        if m and m.group(1).lower() not in ("true", "false"):
            col = m.group(1)
            acc = score.setdefault(col, [0.0, 0, q.get("query", "")])
            acc[0] += float(q.get("total_ms") or 0)
            acc[1] += int(q.get("calls") or 0)
    if not score:
        return None
    col, (total, calls, example) = max(score.items(), key=lambda kv: kv[1][0])
    return {"column": col, "calls": calls, "total_ms": round(total), "example": example[:120],
            "sql": f"CREATE INDEX CONCURRENTLY ON {table} ({col});"}


# insights: (code, severity, test, title, why, action) evaluated over the health snapshot
def pg_findings(h: dict) -> list[dict]:
    out = []

    def add(sev, title, obs, why, action):
        out.append({"severity": sev, "title": title, "observations": obs, "why": why, "action": action})
    c = h.get("connections") or {}
    if c.get("max") and c.get("used", 0) / c["max"] >= 0.8:
        add("high" if c["used"] / c["max"] >= 0.95 else "medium", "Connections almost exhausted",
            [f"{c['used']} of {c['max']} connections in use ({c.get('idle_in_tx', 0)} idle in a transaction)"],
            "New connections will be refused at the limit; apps usually fail with 'too many clients'.",
            "Use a connection pool in the app (or fewer workers); raise the service memory to raise the limit.")
    if c.get("idle_in_tx", 0) >= 3:
        add("medium", "Transactions left open", [f"{c['idle_in_tx']} sessions idle inside a transaction"],
            "Open transactions hold locks and stop vacuum from reclaiming space.",
            "Find the code path that begins a transaction without committing (see oldest query age).")
    hit = h.get("cache_hit")
    if hit is not None and h.get("reads", 0) > 10000 and hit < 0.95:
        add("medium", "Working set larger than memory", [f"cache hit ratio {hit:.1%} over {h['reads']:,} block reads"],
            "Reads go to disk instead of shared buffers; latency rises with load (worse on slow disks).",
            "Raise the service memory, or add indexes so queries read fewer blocks.")
    for t in h.get("seq_heavy", [])[:3]:
        sug = t.get("suggestion")
        obs = [f"{t['seq_scan']:,} sequential scans vs {t['idx_scan']:,} index scans over ~{t['rows']:,} rows"]
        if sug:
            obs.append(f"{sug['calls']:,} calls filter on {sug['column']} ({sug['total_ms']:,} ms in total), e.g. {sug['example']}")
        add("medium", f"Missing index? {t['table']}" + (f" ({sug['column']})" if sug else ""), obs,
            "Each sequential scan reads the whole table; the cost grows linearly with the table.",
            (f"{sug['sql']}  (CONCURRENTLY: no write lock; run it in a migration so Git keeps the schema)"
             if sug else f"Look at the slow queries on {t['table']} and index the columns they filter on."))
    for t in h.get("bloat", [])[:3]:
        add("low", f"Dead rows piling up in {t['table']}", [f"{t['dead']:,} dead vs {t['live']:,} live rows"],
            "Autovacuum is not keeping up; the table and its indexes grow and scans slow down.",
            "Check for long transactions; consider lowering autovacuum_vacuum_scale_factor for this table.")
    for i in h.get("unused_indexes", [])[:3]:
        add("low", f"Unused index {i['index']}", [f"never used since statistics reset; {i['size']}"],
            "Every write maintains it; it costs disk and write time.",
            "Drop it after confirming no rare job needs it (statistics reset on restart).")
    if h.get("oldest_query_s", 0) > 300:
        add("medium", "Long-running query", [f"a query has been running for {int(h['oldest_query_s'])} s"],
            "Long queries hold snapshots (vacuum stalls) and often signal a missing index or a stuck job.",
            "Inspect it in Top queries; cancel it with pg_cancel_backend if it is runaway.")
    return out


VK_INFO = "valkey-info.json"          # root's reading of a Valkey service, for Bridge (state_dir/NAME/)
VK_FRESH = 300


def valkey_numbers(p, ctx, svc) -> dict:
    """INFO and DBSIZE as the service's admin user: root only (it opens the admin password)."""
    info = {}
    for line in _vk(p, ctx, svc, "INFO").splitlines():
        if ":" in line and not line.startswith("#"):
            k, v = line.strip().split(":", 1)
            info[k] = v
    return {"used_memory": int(info.get("used_memory", 0)), "maxmemory": int(info.get("maxmemory", 0)),
            "keys": int((_vk(p, ctx, svc, "DBSIZE").strip() or "0")), "evicted_keys": int(info.get("evicted_keys", 0)),
            "clients": int(info.get("connected_clients", 0)), "rdb_last_bgsave_status": info.get("rdb_last_bgsave_status"),
            "aof_last_write_status": info.get("aof_last_write_status"), "aof_last_bgrewrite_status": info.get("aof_last_bgrewrite_status"),
            "version": info.get("valkey_version")}


def valkey_info(p, ctx, svc) -> dict:
    """What a Valkey service's health shows of its memory, keys and persistence. The broker cannot open the admin
    password (its unit hides the host's age identity), so it shows root's reading, taken every minute
    by `pctl metrics collect`, with its time; none fresh: the numbers are unknown, and say so."""
    if p.in_broker():
        rec = p.read_json(state_dir(ctx) / svc["name"] / VK_INFO, {}) or {}
        nums = rec.get("numbers") if isinstance(rec, dict) else None
        if isinstance(nums, dict) and isinstance(rec.get("t"), (int, float)) and 0 <= p.now() - rec["t"] < VK_FRESH:
            return {**{k: nums.get(k) for k in ("used_memory", "maxmemory", "keys", "evicted_keys", "clients",
                                                 "rdb_last_bgsave_status", "aof_last_write_status", "aof_last_bgrewrite_status", "version")},
                    "measured": rec.get("ts")}
        return {"used_memory": 0, "maxmemory": 0, "measured": None}
    return {**valkey_numbers(p, ctx, svc), "measured": p.iso()}


def record_valkey_info(p, ctx) -> int:
    """Root, every minute (metrics collect): the reading of each running Valkey service, for Bridge."""
    n = 0
    for svc in all_services(ctx):
        if svc.get("kind") != "valkey" or svc.get("stopped"):
            continue
        with contextlib.suppress(Exception):            # one service down must not stop the others' readings
            nums = valkey_numbers(p, ctx, svc)
            p.write_atomic(state_dir(ctx) / svc["name"] / VK_INFO,
                           json.dumps({"ts": p.iso(), "t": p.now(), "numbers": nums}))
            n += 1
    return n


def valkey_findings(h: dict) -> list[dict]:
    out = []
    used, maxm = h.get("used_memory", 0), h.get("maxmemory", 0)
    if maxm and used / maxm > 0.85:
        out.append({"severity": "high" if used / maxm > 0.95 else "medium", "title": "Memory nearly full",
                    "observations": [f"{used // 1048576} MB of {maxm // 1048576} MB used"],
                    "why": "With noeviction, writes fail with OOM errors once the limit is reached.",
                    "action": "Raise the service memory, set TTLs on cache keys, or switch to cache mode."})
    if any(h.get(k) not in (None, "ok") for k in ("rdb_last_bgsave_status", "aof_last_write_status", "aof_last_bgrewrite_status")):
        out.append({"severity": "high", "title": "Persistence is failing",
                    "observations": [f"rdb {h.get('rdb_last_bgsave_status')}, aof {h.get('aof_last_write_status')}, its rewrite {h.get('aof_last_bgrewrite_status')}"],
                    "why": "Data written now may not survive a restart.",
                    "action": "Check disk space and the service log."})
    return out


# --------------------------------------------------------------------------- state

def state_dir(ctx) -> Path:
    return ctx.state / "services"


def secret_dir(ctx) -> Path:
    return Path(ctx.p["age_identity"]).parent.parent / "services"      # /etc/paas/services


# A service record lives in the state tree, which the broker may write, and root turns it into `docker run` arguments
# (boot, start, resize, drills). What can be derived from the name is derived and compared, the image must be the
# engine's own repository pinned by digest, and the address must sit in the platform's service range: a record changed
# outside pctl is refused instead of run. `pctl service check` lists what a server would refuse.
IMAGE_REPOS = {"postgres": "docker.io/library/postgres", "mariadb": "docker.io/library/mariadb", "valkey": "docker.io/valkey/valkey",
               "s3": "docker.io/versity/versitygw", "supabase": "docker.io/supabase/postgres"}
IMAGE_RE = re.compile(r"^(?P<repo>[a-z0-9./-]+):[A-Za-z0-9._-]{1,64}@sha256:[0-9a-f]{64}$")


def record_problems(svc, name: str) -> list[str]:
    """What is wrong with a service record as root would run it (empty: nothing)."""
    import ipaddress
    if not isinstance(svc, dict):
        return ["the record is not an object"]
    out = []
    if svc.get("name") != name or not NAME_RE.match(str(name)):
        out.append(f"its name {svc.get('name')!r} is not the directory's {name!r}")
        return out
    kind = svc.get("kind")
    if kind not in CATALOG:
        return [f"unknown kind {kind!r}"]
    for key, want in (("container", container(name)), ("volume", _volume(name)), ("network", f"paas-svc-{name}")):
        if svc.get(key) != want:
            out.append(f"{key} is {svc.get(key)!r}, not {want!r}")
    m = IMAGE_RE.match(str(svc.get("image", "")))
    if not m or m.group("repo") != IMAGE_REPOS[kind]:
        out.append(f"image {svc.get('image')!r} is not {IMAGE_REPOS[kind]} pinned by digest")
    try:
        net = ipaddress.ip_network(str(svc.get("subnet")))
        if not net.subnet_of(ipaddress.ip_network(f"{SUBNET_BASE}.0.0/16")) or net.prefixlen != 24 or \
                ipaddress.ip_address(str(svc.get("ip"))) not in net:
            raise ValueError
    except ValueError:
        out.append(f"address {svc.get('ip')!r} is not inside its subnet {svc.get('subnet')!r}, a /24 of {SUBNET_BASE}.0.0/16")
    if not isinstance(svc.get("cpus"), (int, float)) or not 0 < float(svc["cpus"]) <= 256:
        out.append(f"cpus {svc.get('cpus')!r} is not a number of CPUs")
    if not re.fullmatch(r"[0-9]{1,6}[kmg]?", str(svc.get("memory", "")).lower()):
        out.append(f"memory {svc.get('memory')!r} is not a size")
    if kind == "supabase":
        import supabase as _sb
        comps = svc.get("components")
        if not isinstance(comps, list) or not set(comps) <= set(_sb.ORDER):
            out.append(f"components {comps!r} are not Supabase components")
    return out


def _read(f: Path, name: str, ctx=None) -> dict:
    svc = svcrecord.read(ctx, f, name) if ctx is not None else safefs.load_json(f)
    bad = record_problems(svc, name)
    if bad:
        raise ServiceError(f"service {name}: its record was changed outside pctl, refusing to use it: " + "; ".join(bad))
    held = svc.get("databases") or {}
    redaction.names(svc.get("ip"), svc.get("container"), *held, *(d.get("role") for d in held.values()))
    return svcrecord.Record(svc)


def load(ctx, name: str) -> dict | None:
    if not NAME_RE.match(name or ""):
        return None
    p = state_dir(ctx) / name / "service.json"
    return _read(p, name, ctx) if p.exists() else None


def all_services(ctx) -> list[dict]:
    """Those whose record can be used; svcrecord.unusable() names the others."""
    d = state_dir(ctx)
    out = []
    # pathlib's glob DOES match hidden directories: retired services (.retired-*) must not count anywhere
    for f in sorted(d.glob("*/service.json")) if d.is_dir() else []:
        if f.parent.name.startswith("."):
            continue
        with contextlib.suppress(ServiceError, ValueError, OSError):
            out.append(_read(f, f.parent.name, ctx))
    return out


def docker_away(p, ctx) -> dict | None:
    """Docker's directory without what was in it (lostdata.py), as it is now. With the platform's lock."""
    import svcrestore
    return lostdata.look(p, ctx, lambda: [v for s in all_services(ctx) for v in svcrestore.data_volumes(s)])


def check_records(ctx) -> dict:
    """`pctl service check`: every service record and what 0.20's checks would refuse in it (read-only)."""
    d = state_dir(ctx)
    rows = []
    for f in sorted(d.glob("*/service.json")) if d.is_dir() else []:
        if f.parent.name.startswith("."):
            continue
        try:
            bad = record_problems(safefs.load_json(f), f.parent.name)
        except (ValueError, OSError) as e:
            bad = [f"unreadable: {e}"]
        rows.append({"service": f.parent.name, "refused": bad})
    return {"checked": len(rows), "refused": [r for r in rows if r["refused"]]}


def recipient(ctx) -> str:
    """For whom this server encrypts what only it may open again."""
    rcp = Path(ctx.p["age_identity"]).with_suffix(".recipient")
    if not rcp.exists():
        rcp = Path(ctx.p["age_identity"]).parent / "host.recipient"
    return safefs.read_text(rcp).strip()


def _seal(p, ctx, path: Path, value: str) -> None:
    ct = p.run(["age", "-r", recipient(ctx), "-a"], input=value).stdout
    p.ensure_dir(path.parent, 0o700)       # a directory the broker writes: no link followed
    p.write_atomic(path, ct, mode=0o600)


def _open(p, ctx, path: Path) -> str:
    return p.run(["age", "-d", "-i", ctx.p["age_identity"], str(path)]).stdout


def counts_match(expected: int, got: int | None) -> bool:
    """Counts are taken just before the dump's own snapshot: on a busy database a few rows may differ.
    Exact on quiet data; otherwise within max(10 rows, 2%) - reported with both numbers either way."""
    return got is not None and abs(got - expected) <= max(10, int(0.02 * expected))


def _password() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(24)).decode().rstrip("=")


def container(name: str) -> str:
    return f"paas-svc-{name}"


def _volume(name: str) -> str:
    return f"paas-svc-{name}-data"


# --------------------------------------------------------------------------- lifecycle

def create(p, ctx, kind: str, name: str, memory: str | None = None, cpus: float = 1.0, who: str = "cli",
           components: list[str] | None = None, options: dict | None = None) -> dict:
    if kind not in CATALOG:
        raise ServiceError(f"unknown kind {kind!r} (supported: {', '.join(CATALOG)})")
    if not NAME_RE.match(name or ""):
        raise ServiceError("service names: lowercase letters, digits and '-', starting with a letter")
    if alien := _not_of(kind, components, options or {}):
        raise ServiceError(f"{name}: {', '.join(alien)}: a {kind} service has no such setting, so nothing was made")
    import standbyrole
    if why := standbyrole.not_here(p, ctx, "databases"):
        raise ServiceError(f"{name}: {why}")
    if away := lostdata.known(p, ctx):
        raise ServiceError(f"{name}: {lostdata.said(away)}. No service is made until it is there again (pctl doctor)")
    if svc := load(ctx, name):
        if making.unfinished(ctx, "create", name) is None or svc["kind"] != kind:
            raise ServiceError(f"service {name!r} already exists")
        return _created(p, ctx, svc)               # cut off once its data directory was ready: what was left is its start
    cat = CATALOG[kind]
    memory = memory or cat["default_memory"]
    mem_b = p.parse_size(memory)
    if mem_b < p.parse_size(cat["min_memory"]):
        raise ServiceError(f"{kind} needs at least {cat['min_memory']}")
    # admission: the budget is shared with apps (pctl capacity)
    committed = p.committed_memory(ctx)
    budget = p.parse_size(ctx.p["memory_budget"])
    if committed + mem_b > budget:
        raise ServiceError(f"memory budget exceeded: {p.fmt_bytes(committed)} committed + {p.fmt_bytes(mem_b)} "
                           f"> {p.fmt_bytes(budget)} (platform.memory_budget)")
    vol, net = _volume(name), f"paas-svc-{name}"
    vols, parts, nets, comps, opts = [vol], [container(name)], [net], [], {}
    if kind == "supabase":
        import supabase as _sb
        comps = list(components) if components is not None else list(_sb.DEFAULT_COMPONENTS)
        comps = [c for c in _sb.ORDER if c in comps]
        if not set(components or comps) <= set(_sb.ORDER) or not {"rest", "gw", "tls"} <= set(comps):
            raise ServiceError(f"supabase components: rest, gw and tls are required; auth, storage, functions and egress are "
                               f"optional (got {components})")
        _sb.memory_split(p, memory, comps)
        vols += [f"paas-svc-{name}-config", f"paas-svc-{name}-tls"] + [f"paas-svc-{name}-{c}" for c in ("storage", "functions") if c in comps]
        parts += [f"paas-svcinit-{name}", *(f"{container(name)}-{c}" for c in _sb.ORDER)]
        nets += [f"{net}-egress", f"{net}-pub"]
        opts = supabase_options(options or {}, comps, allowed_domains(ctx))
        _own_name(p, ctx, name, opts)
    if kind == "s3" and (host := ((options or {}).get("public") or {}).get("host")):
        nets += [f"{net}-pub"]
        opts = {"public": {"host": _public_host(host, allowed_domains(ctx))}}
        _own_name(p, ctx, name, opts)
    _undo(p, ctx, "create", name)                      # what a create of this name left when it was cut off
    for v in vols:
        if p.run(["docker", "volume", "inspect", v], check=False).returncode == 0:
            import svcrestore
            raise ServiceError(f"volume {v} already exists, and nothing here writes over data. " + (
                f"It is of a service that was deleted. To bring that one back: pctl service restore {name} --kept" if svcrestore._retired(sys.modules[__name__], ctx, name)
                else f"If nobody needs it: docker volume rm {v}. Or take another name"))
    labels = ["--label", "paas.platform=true", "--label", f"paas.stateful={kind}", "--label", f"paas.service-name={name}"]
    if p.run(["docker", "network", "inspect", net], check=False).returncode == 0:
        if not _remove_network(p, net):                # a leftover from an interrupted delete
            raise ServiceError(f"network {net} exists and is in use; refusing to share it")
    used = taken_subnets(p, ctx)
    subnet = pick_subnet(used)
    ip = subnet.replace(".0/24", ".10")
    if opts.get("public"):
        opts["public"]["subnet"] = pick_subnet(used | {subnet})
    fetching.need(p, cat["image"])
    _former_keys(ctx, name)
    record = state_dir(ctx) / name / "service.json"
    making.begin(p, ctx, "create", name, "services", unless=str(record), containers=parts, volumes=vols, networks=nets,
                 dirs=[str(state_dir(ctx) / name), str(secret_dir(ctx) / name), str(ctx.run / "svc" / name)])
    try:
        p.run(["docker", "network", "create", "--internal", *making.subnet(subnet), *labels, net])
        for v in vols:
            # Storage's files (and function bundles) ride the nightly host backup (restic keeps xattrs)
            p.run(["docker", "volume", "create", *labels,
                   *(["--label", "paas.backup=true"] if v.endswith(("-storage", "-functions")) else []), v])
        if kind == "supabase":
            return _create_supabase(p, ctx, name, cat, memory, cpus, who, vol, net, subnet, ip, comps, opts)
        return _create_rest(p, ctx, kind, name, cat, memory, cpus, who, vol, net, subnet, ip, labels, opts)
    except BaseException:                              # nothing of a failed create stays behind (no data yet)
        record.unlink(missing_ok=True)
        with contextlib.suppress(ServiceError):        # what could not be removed is written down, and tried again
            _undo(p, ctx, "create", name)
        raise


def _not_of(kind: str, components: list[str] | None, options: dict) -> list[str]:
    """The settings asked for that a service of this kind has not: to make it without them would say nothing of that."""
    public = options.get("public") or {}
    return [] if kind == "supabase" else [
        *(["components (Auth, Storage, functions)"] if components is not None else []), *(["--egress-allow"] if options.get("egress_allow") else []),
        *(["--public-paths"] if public.get("paths") else []), *(["--public-host"] if public.get("host") and kind != "s3" else [])]


def _undo(p, ctx, what: str, name: str) -> list[str]:
    try:
        return making.undo(p, ctx, what, name)
    except making.Stays as e:
        raise ServiceError(f"{name}: what a run that was cut off left cannot be taken away: {e}") from e


def _created(p, ctx, svc: dict) -> dict:
    """A service whose data directory is ready and whose record is written: it starts, and is told what every new one is told."""
    name, kind = svc["name"], svc["kind"]
    start(p, ctx, name, wait=180 if kind == "supabase" else 90)
    if kind == "postgres":   # app roles may connect to their own database only, never to the maintenance ones
        close_own_databases(p, svc)
    svc = load(ctx, name)
    if svc.get("public") and hasattr(p, "publish_planes"):
        p.publish_planes(ctx)
    ctx.event("service.created", service=name, kind=kind, version=svc["version"], memory=svc["memory"], by=svc.get("by"),
              **({"components": svc["components"]} if kind == "supabase" else {}))
    making.settle(p)
    making.done(ctx, "create", name)
    return svc


def _former_keys(ctx, name: str) -> None:
    """The sealed credentials of a deleted service of this name go to its record, as a purge does it: its backups are put back with them. The
    new one wrote over them, and took them along when its creation was cut off."""
    import svcrestore
    old, here = svcrestore._retired(sys.modules[__name__], ctx, name), secret_dir(ctx) / name
    if old and here.is_dir() and not (secret_dir(ctx) / old[0].name).exists():
        here.rename(secret_dir(ctx) / old[0].name)


def _create_rest(p, ctx, kind, name, cat, memory, cpus, who, vol, net, subnet, ip, labels, opts) -> dict:
    admin = _password()
    _seal(p, ctx, secret_dir(ctx) / name / "admin.age", admin)
    svc = {"name": name, "kind": kind, "image": cat["image"], "version": cat["version"], "major": cat["major"],
           "memory": memory, "cpus": float(cpus), "network": net, "subnet": subnet, "ip": ip, "volume": vol,
           "container": container(name), "protected": True, "created": p.iso(), "by": who, "databases": {}, "mode": "store", **opts}
    if kind == "postgres":
        # planner settings from the measured host (pinned in the record: a re-profile never changes a running
        # service behind the operator's back; `pctl host` shows when a service's settings differ from the host)
        svc["planner"] = p.host_pg_hints(ctx)
    init_data(p, svc, admin)
    save(p, ctx, svc)
    return _created(p, ctx, svc)


def init_data(p, svc: dict, admin: str, acl: str | None = None) -> None:
    """An empty data volume made ready for its engine: owned by the engine's uid; PostgreSQL's cluster with the platform's
    options and access rules, MariaDB's system tables, a store's two directories, or Valkey's users (`acl`, the administrator alone by default)."""
    cat, vol = CATALOG[svc["kind"]], svc["volume"]
    user = f"{cat['uid']}:{cat['uid']}"
    # only CAP_CHOWN for this one step, no network
    p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "-v", f"{vol}:/d",
           "--entrypoint", "chown", svc["image"], user, "/d"])
    run = ["docker", "run", "--rm", "--label", "paas.step=true", "-i", "--network", "none", "--user", user, "--cap-drop", "ALL"]
    if svc["kind"] == "postgres":
        init = ("set -e; initdb -D /var/lib/postgresql/data -U postgres --auth-local=trust --auth-host=scram-sha-256 "
                "--pwfile=/dev/stdin -E UTF8 --no-locale --data-checksums >/dev/null; "   # C locale: immune to libc drift
                "printf '%s' \"$HBA\" > /var/lib/postgresql/data/pg_hba.conf")
        p.run([*run, "-e", f"HBA={PG_HBA}", "-v", f"{vol}:{cat['data']}", "--entrypoint", "sh", svc["image"], "-c", init],
              input=admin + "\n", timeout=300)
    elif svc["kind"] == "mariadb":
        mariadb.init(p, svc, run, admin)
    elif svc["kind"] == "s3":
        objectstore.init(p, svc, cat["uid"])
    else:
        p.run([*run, "-v", f"{vol}:/data", "--entrypoint", "sh", svc["image"], "-c", "cat > /data/users.acl"],
              input=acl or valkey_acl({"paas-admin": admin}))


def volume_labels(svc: dict) -> list[str]:
    return ["--label", "paas.platform=true", "--label", f"paas.stateful={svc['kind']}", "--label", f"paas.service-name={svc['name']}"]


def allowed_domains(ctx) -> list[str]:
    return [d.lower() for d in (ctx.p.get("allowed_domains") or [ctx.p["domain"]])]


def _own_name(p, ctx, name: str, opts: dict) -> None:
    """The front door gives an app's name to the app: a plane that was given one answered nowhere."""
    import hostclaims
    host = (opts.get("public") or {}).get("host")
    if host and (who := hostclaims.owner(p, ctx, host, but=f"the service {name}")):
        raise ServiceError(f"public host {host} already belongs to {who}: a name has one owner")


def _public_host(host: str, domains: list[str] | None) -> str:
    """A name the front door may serve: one under a domain of the platform's, never the domain itself."""
    import supabase as _sb
    if not _sb.HOST_RE.match(host):
        raise ServiceError(f"public host {host!r} is not a DNS name")
    if domains is not None and not any(host.endswith("." + d) for d in domains):
        raise ServiceError(f"public host {host} is not under an allowed domain ({', '.join(domains)}): "
                           "add the domain to allowed_domains in platform.toml first")
    return host


def supabase_options(opts: dict, comps: list[str], domains: list[str] | None = None) -> dict:
    """Validated plane options: egress_allow (host:port list, needs the egress part) and public.host (a name under
    one of the platform's allowed domains, never a domain itself: the front door serves nothing else)."""
    import supabase as _sb
    out = {}
    allow = sorted(set(opts.get("egress_allow") or []))
    bad = [a for a in allow if not _sb.EGRESS_RE.match(a)]
    if bad:
        raise ServiceError(f"egress allowlist entries must be host:443 or host:80 with a public DNS name (got {bad})")
    if allow and "egress" not in comps:
        raise ServiceError("an egress allowlist needs the egress component")
    if allow:
        out["egress_allow"] = allow
    host = (opts.get("public") or {}).get("host")
    if host is not None:
        _public_host(host, domains)
        if "gw" not in comps:
            raise ServiceError("a public name needs the gw component")
        paths = list((opts.get("public") or {}).get("paths") or _sb.PUBLIC_PATHS_DEFAULT)
        unknown = [x for x in paths if x not in _sb.PUBLIC_PATHS]
        if unknown:
            raise ServiceError(f"unknown public path set(s) {unknown} (known: {', '.join(_sb.PUBLIC_PATHS)})")
        out["public"] = {"host": host, "paths": paths}
    return out


def _create_supabase(p, ctx, name, cat, memory, cpus, who, vol, net, subnet, ip, comps, opts=None) -> dict:
    import supabase as _sb
    admin = _password()
    _seal(p, ctx, secret_dir(ctx) / name / "admin.age", admin)       # supabase_admin: the engine's superuser
    for role in _sb.role_secrets(comps=comps):                       # one password per role, never shared
        _seal(p, ctx, secret_dir(ctx) / name / "roles" / f"{role}.age", _password())
    _seal(p, ctx, secret_dir(ctx) / name / "keys.age", json.dumps(_sb.keygen(p, ctx)))
    svc = {"name": name, "kind": "supabase", "image": cat["image"], "version": cat["version"], "major": cat["major"],
           "memory": memory, "cpus": float(cpus), "network": net, "subnet": subnet, "ip": ip, "volume": vol,
           "container": container(name), "protected": True, "created": p.iso(), "by": who, "databases": {}, "mode": "store",
           "components": comps, "planner": p.host_pg_hints(ctx),
           "component_versions": {c: _sb.COMPONENTS[c]["version"] for c in comps}, **(opts or {})}
    vols = _sb.volumes(svc)
    for img in (_sb.ENGINE["image"], *(_sb.COMPONENTS[c]["image"] for c in comps)):
        fetching.need(p, img)
    _sb.init_engine(p, svc, vols, admin, name=f"paas-svcinit-{name}")
    # the engine generated a root key for Vault/pgsodium on its config volume: sealed here as well, so losing
    # that volume never makes Vault data unreadable
    _sb.seal_root_key(sys.modules[__name__], p, ctx, svc)
    for comp in ("tls", "storage"):                               # each part owns its own volume, nothing else
        if comp in comps:
            t = _sb.COMPONENTS[comp]["uid"]
            p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "-v", f"{vols[comp]}:/d",
                   "--entrypoint", "chown", _sb.COMPONENTS["tls"]["image"], f"{t}:{t}", "/d"])
    save(p, ctx, svc)
    return _created(p, ctx, svc)


def configure(p, ctx, name: str, egress_allow: list | None = None, public_host: str | None = None,
              public_paths: list | None = None, site_url: str | None = None, redirect_urls: list | None = None,
              smtp: dict | None = None, smtp_password: str | None = None, smtp_off: bool = False,
              who: str = "cli") -> dict:
    """Change a plane's egress allowlist, public name, where Auth's e-mail links land (site URL, allowed
    redirects), or Auth's mail relay (smtp: {relay, user, sender, sender_name}, each None to keep; the password
    is sealed like every service credential and never stored in the service record). Only the parts that read
    them are recreated (seconds; the engine and its data are untouched). The egress part itself is chosen at
    create: adding it later would mean recreating the engine with a proxy, which this command does not do behind
    your back."""
    import supabase as _sb
    svc = load(ctx, name)
    if svc and svc["kind"] == "s3":
        if not public_host or any(x is not None for x in (egress_allow, public_paths, site_url, redirect_urls, smtp, smtp_password)) or smtp_off:
            raise ServiceError(f"{name}: a store of buckets has one setting, its public name: pctl service configure {name} --public-host files.example.com")
        return _public_store(p, ctx, svc, public_host, who)
    if not svc or svc["kind"] != "supabase":
        raise ServiceError("configure: needs a supabase or an s3 service")
    comps = svc.get("components") or []
    before = json.loads(json.dumps({k: svc.get(k) for k in ("egress_allow", "public", "auth")}))
    sealed = secret_dir(ctx) / name / _sb.SMTP_PASSWORD_FILE
    if smtp_off and (smtp is not None or smtp_password is not None):
        raise ServiceError("--smtp-off cannot be combined with other SMTP settings")
    if smtp is not None or smtp_password is not None:
        if "auth" not in comps or "egress" not in comps:
            raise ServiceError("an SMTP relay needs the auth and egress components (Auth reaches the relay through egress)")
        smtp = smtp or {}
        try:
            relay = _sb.smtp_options(smtp.get("relay"), smtp.get("user"), smtp.get("sender"), smtp.get("sender_name"),
                                     _sb.smtp_of(svc))
        except _sb.SupabaseError as e:
            raise ServiceError(str(e))
        if smtp_password is not None and (not smtp_password.strip() or len(smtp_password) > 1024
                                          or any(ord(ch) < 32 or ord(ch) == 127 for ch in smtp_password.strip())):
            raise ServiceError("SMTP password must be 1-1024 printable characters on one line")
        if smtp_password is None and not sealed.exists():
            raise ServiceError("a new SMTP relay needs its password (--smtp-password-file FILE, or - to type or pipe it)")
        svc["auth"] = {**(svc.get("auth") or {}), "smtp": relay}
    if smtp_off and _sb.smtp_of(svc):
        svc["auth"] = {k: v for k, v in (svc.get("auth") or {}).items() if k != "smtp"}
    opts = {"egress_allow": egress_allow if egress_allow is not None else svc.get("egress_allow") or []}
    if public_host or svc.get("public"):
        opts["public"] = {"host": public_host or svc["public"]["host"],
                          "paths": public_paths or (svc.get("public") or {}).get("paths") or None}
    new = supabase_options(opts, comps, allowed_domains(ctx))
    if public_host:
        _own_name(p, ctx, name, new)
    if new.get("public"):
        new["public"]["subnet"] = (svc.get("public") or {}).get("subnet") or pick_subnet(taken_subnets(p, ctx))
    svc.update(new)
    if site_url is not None or redirect_urls is not None:
        try:
            svc["auth"] = _sb.auth_options(site_url, redirect_urls, svc.get("auth"))
        except _sb.SupabaseError as e:
            raise ServiceError(str(e))
    recreate = []
    # the relay (or its password) changed: egress carries the route, Auth reads the settings and the password
    relay_changed = smtp_password is not None or _sb.smtp_of(svc) != _sb.smtp_of({"auth": before["auth"]})
    if (svc.get("egress_allow") != before["egress_allow"] or relay_changed) and "egress" in comps:
        recreate.append("egress")
    strip = lambda pub: {k: v for k, v in (pub or {}).items() if k != "paths"}   # noqa: E731
    if strip(svc.get("public")) != strip(before["public"]):
        recreate += [c for c in ("auth", "storage", "gw", "tls") if c in comps]
    # only the path sets changed: the front door alone enforces them, so nothing in the plane restarts
    if (svc.get("auth") != before["auth"] or relay_changed) and "auth" in comps and "auth" not in recreate:
        recreate.append("auth")
    if smtp_password is not None:
        _seal(p, ctx, sealed, smtp_password.strip())              # sealed only once every setting is valid
    save(p, ctx, svc)
    if recreate:
        _sb.stop_components(p, svc, recreate)
        for c in recreate:
            p.run(["docker", "rm", "-f", _sb.cname(svc, c)], check=False)
        try:
            _sb.start_components(sys.modules[__name__], p, ctx, svc, only=recreate)
        except _sb.SupabaseError as e:
            raise ServiceError(str(e))
    if smtp_off and not _sb.smtp_of(svc):
        sealed.unlink(missing_ok=True)                            # no relay: its password is not kept anywhere
    if svc.get("public") != before["public"] and hasattr(p, "publish_planes"):
        p.publish_planes(ctx)                       # the front door learns (or forgets) the public name
    ctx.event("service.configured", service=name, egress_allow=svc.get("egress_allow"), public=svc.get("public"),
              auth=svc.get("auth"), recreated=recreate, by=who)
    return {"service": name, "egress_allow": svc.get("egress_allow"), "public": svc.get("public"), "auth": svc.get("auth"),
            "recreated": recreate}


def _public_store(p, ctx, svc: dict, host: str, who: str) -> dict:
    """A public name for a store of buckets, for the addresses an app gives to a browser. The engine stays up: it only joins one more network."""
    name = svc["name"]
    new = {"public": {"host": _public_host(host, allowed_domains(ctx))}}
    _own_name(p, ctx, name, new)
    new["public"]["subnet"] = (svc.get("public") or {}).get("subnet") or pick_subnet(taken_subnets(p, ctx))
    svc.update(new)
    save(p, ctx, svc)
    if p.container_running(svc["container"]):
        objectstore.join_public(p, svc)
    p.publish_planes(ctx)
    ctx.event("service.configured", service=name, public=svc["public"], by=who)
    users = bound_apps(ctx, name, p)
    return {"service": name, "public": svc["public"], **({"next": [f"deploy {', '.join(users)} again: the new name reaches an app with its next deploy"]} if users else {})}


FUNCTION_BUNDLE_MAX = 32 * 2**20
ENTRYPOINT_RE = re.compile(r"^file:///[A-Za-z0-9_./-]+\.(ts|tsx|js|mjs)$")


def functions_deploy(p, ctx, name: str, manifest: Path, bundles: Path, who: str = "cli") -> dict:
    """Deploy prebuilt Edge Functions (eszip bundles, built in a build VM or CI with `edge-runtime bundle`) to a plane.
    The manifest names each function, its entrypoint inside the bundle, verify_jwt (default true, as on the
    platform) and the secrets it gets, each read from the plane's own Vault (so a scheduler secret the database
    sends and the one the function checks are the same value, never typed or printed). Bundles not in the manifest
    are removed. Only the functions part restarts; then each function is called once to prove it boots."""
    import hashlib
    import supabase as _sb
    svc = load(ctx, name)
    if not svc or svc["kind"] != "supabase" or "functions" not in (svc.get("components") or []):
        raise ServiceError("functions: needs a supabase service created with --functions")
    try:
        man = safefs.load_json(Path(manifest))
    except (OSError, ValueError) as e:
        raise ServiceError(f"functions: manifest unreadable: {e}")
    fns = man.get("functions", man) if isinstance(man, dict) else None
    if not isinstance(fns, dict) or not fns:
        raise ServiceError("functions: the manifest maps function names to settings")
    out, blobs = {}, {}
    for fn, spec in sorted(fns.items()):
        if not _sb.FUNCTION_NAME_RE.match(fn) or not isinstance(spec, dict):
            raise ServiceError(f"functions: bad entry {fn!r}")
        b = Path(bundles) / f"{fn}.eszip"
        if b.is_symlink() or not b.is_file() or b.stat().st_size > FUNCTION_BUNDLE_MAX:
            raise ServiceError(f"functions: {b} missing, a link, or over {FUNCTION_BUNDLE_MAX // 2**20} MiB")
        data = safefs.read_bytes(b)
        if not data.startswith(b"ESZIP"):
            raise ServiceError(f"functions: {b} is not an eszip bundle (edge-runtime bundle)")
        sha = hashlib.sha256(data).hexdigest()
        if spec.get("sha256") and spec["sha256"] != sha:
            raise ServiceError(f"functions: {fn}: bundle digest differs from the manifest's")
        if not ENTRYPOINT_RE.match(str(spec.get("entrypoint") or "")):
            raise ServiceError(f"functions: {fn}: entrypoint must be the bundle's file:/// path of its index.ts")
        env = spec.get("env") or {}
        for k, src in env.items():
            if not _sb.FUNCTION_ENV_RE.match(k) or k.startswith("SUPABASE_"):
                raise ServiceError(f"functions: {fn}: env name {k!r} not allowed (SUPABASE_* are the platform's)")
            if not (isinstance(src, dict) and set(src) == {"vault"} and isinstance(src["vault"], str) and src["vault"]):
                raise ServiceError(f"functions: {fn}: {k}: source must be {{\"vault\": \"<secret name>\"}}")
        out[fn] = {"sha256": sha, "size": len(data), "entrypoint": spec["entrypoint"],
                   "verify_jwt": bool(spec.get("verify_jwt", True)),
                   "memory_mb": max(32, min(512, int(spec.get("memory_mb") or 150))),
                   "timeout_s": max(5, min(400, int(spec.get("timeout_s") or 150))), "env": env}
        blobs[fn] = data
    values: dict = {}
    for fn, spec in out.items():
        for k, src in spec["env"].items():
            r = _sb.psql(p, svc["container"], "SELECT coalesce(json_agg(decrypted_secret), '[]') FROM vault.decrypted_secrets "
                         f"WHERE name = {_sb._lit(src['vault'])}", check=False)
            got = json.loads(r.stdout or "[]") if r.returncode == 0 else []
            if len(got) != 1 or not got[0]:
                raise ServiceError(f"functions: {fn}: {k}: Vault in {name} has {len(got)} readable secret(s) named "
                                   f"{src['vault']!r} (needs exactly one)")
            values.setdefault(fn, {})[k] = got[0]
    root = Path(json.loads(p.run(["docker", "volume", "inspect", _sb.volumes(svc)["functions"]]).stdout)[0]["Mountpoint"])
    for fn, data in blobs.items():
        # a fresh name (O_EXCL | O_NOFOLLOW), not a fixed one opened by name: the volume is mounted read-only in the
        # functions container today, and a link left in it must still not be written through
        fd, tmp = tempfile.mkstemp(dir=root, prefix=f".{fn}.eszip.")
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
            os.fchmod(fh.fileno(), 0o644)
        os.replace(tmp, root / f"{fn}.eszip")
    for old in root.glob("*.eszip"):
        if old.stem not in blobs:
            old.unlink()
    _seal(p, ctx, secret_dir(ctx) / name / "functions.env.age", json.dumps(values))
    svc["edge_functions"] = {fn: {**spec, "deployed_at": p.iso(), "by": who} for fn, spec in out.items()}
    save(p, ctx, svc)
    _sb.stop_components(p, svc, ["functions"])
    p.run(["docker", "rm", "-f", _sb.cname(svc, "functions")], check=False)
    try:
        _sb.start_components(sys.modules[__name__], p, ctx, svc, only=["functions"])
    except _sb.SupabaseError as e:
        raise ServiceError(str(e))
    visitor = _sb.keys_of(sys.modules[__name__], p, ctx, svc)["anon_key_asymmetric"]
    report = {fn: _sb.probe_function(svc, fn, visitor) for fn in out}
    ctx.event("service.functions", service=name, functions={fn: out[fn]["sha256"] for fn in out}, by=who,
              booted=all(r["booted"] for r in report.values()))
    return {"service": name, "functions": {fn: {"sha256": out[fn]["sha256"], "verify_jwt": out[fn]["verify_jwt"],
                                                "secrets": sorted(out[fn]["env"]), **report[fn]} for fn in out},
            "ok": all(r["booted"] for r in report.values())}


def container_peak(p, container: str) -> int | None:
    """The most memory a container has held since it started (cgroup v2 memory.peak), or None if unknown."""
    r = p.run(["docker", "inspect", "--type", "container", "-f", "{{.Id}}", container], check=False)   # its network shares the name
    cid = (r.stdout or "").strip() if r.returncode == 0 else ""
    if not re.fullmatch(r"[0-9a-f]{64}", cid):
        return None
    for base in (Path("/sys/fs/cgroup/system.slice"), Path("/sys/fs/cgroup/docker")):
        for f in (base / f"docker-{cid}.scope" / "memory.peak", base / cid / "memory.peak"):
            try:
                return int(safefs.read_text(f).strip())
            except (OSError, ValueError):
                continue
    return None


def resize(p, ctx, name: str, memory: str, who: str = "cli") -> dict:
    """Change a service's memory in place. The engine's limit moves at once: no restart, no interruption. The engine
    settings sized from it (shared_buffers, work_mem, connections) follow at its next start. A lower value is refused
    below twice the engine's peak since it started, so nothing it does today is squeezed. A higher one is admitted
    against the memory budget, like a create. A store of buckets (s3) is started again: a second or two."""
    svc = load(ctx, name)
    if not svc:
        raise ServiceError(f"no service {name!r}")
    if svc["kind"] == "valkey":
        raise ServiceError("resize: valkey fixes maxmemory when it starts; not supported yet")
    cat = CATALOG[svc["kind"]]
    new_b, old_b = p.parse_size(memory), p.parse_size(svc["memory"])
    if new_b < p.parse_size(cat["min_memory"]):
        raise ServiceError(f"{svc['kind']} needs at least {cat['min_memory']}")
    if svc["kind"] == "supabase":
        import supabase as _sb
        try:
            eng_new = _sb.memory_split(p, memory, svc.get("components") or [])["db"]
            eng_old = _sb.memory_split(p, svc["memory"], svc.get("components") or [])["db"]
        except _sb.SupabaseError as e:
            raise ServiceError(str(e))
    else:
        eng_new, eng_old = new_b, old_b
    if new_b > old_b:
        committed, budget = p.committed_memory(ctx), p.parse_size(ctx.p["memory_budget"])
        if committed - old_b + new_b > budget:
            raise ServiceError(f"memory budget exceeded: {p.fmt_bytes(committed - old_b + new_b)} > {p.fmt_bytes(budget)} "
                               f"(platform.memory_budget)")
    if svc["kind"] == "s3":                # what it keeps in memory is told to it when it starts, and what the files take besides says nothing of its need
        import svcupdate
        before, svc["memory"] = svc["memory"], memory
        away = None if svc.get("stopped") else svcupdate.swap(sys.modules[__name__], p, ctx, svc)
        save(p, ctx, svc)
        ctx.event("service.resized", service=name, memory=memory, before=before, away_s=away, who=who)
        return {"service": name, "memory": memory, "before": before, "restarted": away is not None, "away_s": away}
    peak = container_peak(p, svc["container"])
    if eng_new < eng_old:
        if peak is None:
            raise ServiceError(f"{name}: the engine's peak memory is unknown (is it running?); not lowering blind")
        if eng_new < 2 * peak:
            raise ServiceError(f"{name}: the engine has held up to {peak // 2**20} MiB since it started; "
                               f"{eng_new // 2**20} MiB would leave less than twice that")
    p.run(["docker", "update", "--memory", str(eng_new), "--memory-swap", str(eng_new), svc["container"]])
    before = svc["memory"]
    svc["memory"] = memory
    save(p, ctx, svc)
    ctx.event("service.resized", service=name, memory=memory, before=before, engine_mb=eng_new // 2**20,
              peak_mb=None if peak is None else peak // 2**20, who=who)
    out = {"service": name, "memory": memory, "before": before, "engine_mb": eng_new // 2**20,
           "engine_peak_mb": None if peak is None else peak // 2**20, "restarted": False}
    if svc["kind"] in ("postgres", "supabase"):
        out["settings_at_next_start"] = pg_settings(eng_new // 2**20, svc.get("planner"))
    elif svc["kind"] == "mariadb":
        out["settings_at_next_start"] = mariadb.settings(eng_new // 2**20)
    return out


def save(p, ctx, svc: dict) -> None:
    svcrecord.write(p, ctx, svc)


def run_args(p, svc: dict, ctx=None) -> list[str]:
    if svc["kind"] == "supabase":
        import supabase as _sb
        return _sb.engine_args(p, svc, _sb.memory_split(p, svc["memory"], svc["components"])["db"],
                               certs=_sb.write_engine_certs(ctx, svc) if ctx is not None else None)
    cat = CATALOG[svc["kind"]]
    mem = str(p.parse_size(svc["memory"]))
    base = ["docker", "run", "-d", "--name", svc["container"], "--hostname", svc["name"], "--restart", "unless-stopped",
            "--network", svc["network"], "--ip", svc["ip"], "--user", f"{cat['uid']}:{cat['uid']}", "--read-only",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--memory", mem, "--memory-swap", mem,
            "--cpus", str(svc["cpus"]), "--pids-limit", "256", "--stop-timeout", "120", "--label", "paas.platform=true",
            "--label", f"paas.stateful={svc['kind']}", "--label", f"paas.service-name={svc['name']}",
            *logshare.flags(f"paas/svc/{svc['name']}"), "-v", f"{svc['volume']}:{cat['data']}"]
    if svc["kind"] == "postgres":
        settings = pg_settings(mb(p, svc["memory"]), svc.get("planner"))
        wal_mount, wal_settings = archive_of(svc).run_extra(svc)      # point-in-time recovery: the archive volume (pitr.py)
        base += wal_mount
        settings.update(wal_settings)
        args = []
        for k, v in settings.items():
            args += ["-c", f"{k}={v}"]
        return base + ["--tmpfs", f"/var/run/postgresql:uid={cat['uid']},gid={cat['uid']},mode=0700", "--tmpfs", "/tmp",
                       "--shm-size", "64m", "--health-cmd", "pg_isready -q -U postgres -h /var/run/postgresql",
                       "--health-interval", "10s", *making.SOON, "--health-retries", "6", svc["image"], "postgres", *args]
    if svc["kind"] == "mariadb":
        return mariadb.run_args(svc, base, cat["uid"], mb(p, svc["memory"]), *archive_of(svc).run_extra(svc))
    if svc["kind"] == "s3":
        return objectstore.run_args(ctx, svc, base, mb(p, svc["memory"]))
    maxmem = int(mb(p, svc["memory"]) * 0.75)
    policy = "allkeys-lru" if svc.get("mode") == "cache" else "noeviction"
    return base + ["--tmpfs", "/tmp", "--health-cmd", "valkey-cli ping 2>&1 | grep -qE 'PONG|NOAUTH'",
                   "--health-interval", "10s", *making.SOON, svc["image"], "valkey-server", "--dir", "/data", "--port", "6379",
                   "--aclfile", "/data/users.acl", "--protected-mode", "no", "--appendonly", "yes",
                   "--appendfsync", "everysec", "--save", "900 1 300 10", "--maxmemory", f"{maxmem}mb",
                   "--maxmemory-policy", policy, *(x for k, v in archive_of(svc).run_extra(svc)[1].items() for x in (f"--{k}", v))]


def archive_of(svc: dict):
    """What keeps the archive of an engine of this kind, for a restore to a moment: pitr.py, binlog.py or aoflog.py. None: there is none for it."""
    import aoflog
    import binlog
    import pitr
    return {"postgres": pitr, "mariadb": binlog, "valkey": aoflog}.get(svc.get("kind") or "")


def single_writer_check(p, svc: dict) -> None:
    """No other container (running or stopped) may mount the data volume."""
    vols = [svc["volume"]] + ([f"{svc['container']}-config"] if svc["kind"] == "supabase" else [])
    for vol in vols:
        ids = p.run(["docker", "ps", "-a", "--filter", f"volume={vol}", "--format", "{{.Names}}"]).stdout.split()
        others = [n for n in ids if n not in (svc["container"], f"{svc['container']}-base")]      # a base backup reads it beside the engine (binlog.py)
        if others:
            raise ServiceError(f"{vol} is mounted by {others}: refusing to start a second writer")


def start(p, ctx, name: str, wait: int = 90) -> dict:
    svc = load(ctx, name)
    if not svc:
        raise ServiceError(f"no service {name!r}")
    if fence := p.fenced_now(ctx):               # it would write beside the server that took over, until the next check stops it
        raise ServiceError(f"{name}: this server is fenced ({fence.get('why')}): it starts nothing (pctl standby status)")
    import svcrestore
    if not (svcrestore.unfinished(ctx, name) or {"whole": True}).get("whole"):
        raise ServiceError(f"{name}: its restore was cut off, so its volume holds half of its data: pctl service restore {name}")
    if svc.get("purging"):
        raise ServiceError(f"{name}: its deletion was cut off. To end it: pctl service delete {name} --purge --confirm {name}")
    if svc.get("stopped"):           # stopped on purpose: its memory went back to the budget, so it is admitted again
        budget, need, used = p.parse_size(ctx.p["memory_budget"]), p.parse_size(svc["memory"]), p.committed_memory(ctx)
        if used + need > budget:
            raise ServiceError(f"{name}: starting it would reserve {p.fmt_bytes(used + need)} of the {p.fmt_bytes(budget)} "
                               f"memory budget. Free memory first (stop or resize a service, remove an app), or raise "
                               f"memory_budget in /etc/paas/platform.toml if the machine has the room")
    single_writer_check(p, svc)
    st = p.run(["docker", "inspect", "-f", "{{.State.Running}}", svc["container"]], check=False)
    fresh = st.returncode != 0 or st.stdout.strip() != "true"
    if fresh and (why := svcrestore.lost(p, svc)):   # Docker would make an empty one, for an engine that never comes up
        away = lostdata.known(p, ctx)
        raise ServiceError(f"{name}: {why}. " + (f"{lostdata.said(away)} (pctl doctor)" if away else
                                                 f"Its data comes back from its backup: pctl service restore {name}"))
    import planeparts
    import supabase as _sb
    if missing := planeparts.gone(_sb, p, ctx, svc):
        raise ServiceError(planeparts.say(svc, missing))
    store = svc["kind"] == "s3"
    if store:
        objectstore.materialize(sys.modules[__name__], p, ctx, svc)
    if fresh:
        with making.way(p, svc["container"], {svc["network"]: svc["ip"], **({objectstore.public_network(svc): objectstore.public_ip(svc)} if store else {})}):
            if st.returncode != 0 or not making.started(p, svc["container"]):
                ensure_network(p, ctx, svc)
                making.named(p, run_args(p, svc, ctx))
    deadline = time.time() + wait
    while time.time() < deadline:
        h = p.run(["docker", "inspect", "-f", "{{.State.Health.Status}}", svc["container"]], check=False).stdout.strip()
        if h == "healthy":
            if svc["kind"] == "supabase":
                import supabase as _sb
                try:
                    _sb.set_role_passwords(sys.modules[__name__], p, ctx, svc)   # the sealed passwords are the truth
                    _sb.start_components(sys.modules[__name__], p, ctx, svc)
                except _sb.SupabaseError as e:
                    raise ServiceError(str(e))
            if store:
                objectstore.join_public(p, svc)
            if fresh and svc["kind"] == "mariadb" and mariadb.upgraded(p, svc["container"]):
                ctx.event("service.system_tables", service=name, version=svc["version"])
            if fresh and svc["kind"] == "postgres" and (svc.get("pitr") or {}).get("on"):
                # PostgreSQL looks at archive_timeout only after its first checkpoint since the start, which comes up to
                # five minutes later (measured on 17.12): until then nothing would reach the archive
                _exec(p, svc, "CHECKPOINT;", timeout=300)
            cur = load(ctx, name) or svc
            if cur.pop("stopped", None):
                save(p, ctx, cur)
                ctx.event("service.started", service=name)
                if cur.get("public") and hasattr(p, "publish_planes"):
                    p.publish_planes(ctx)                   # its public name reaches the gateway again
            return cur
        time.sleep(1)
    raise ServiceError(f"{name}: not healthy after {wait} s (see: journalctl CONTAINER_TAG=paas/svc/{name})" + (
        f". It says: {said}" if (said := engine_says(p, svc["container"])) else ""))


SAYS = re.compile(r"\b(?:FATAL|PANIC|ERROR|Error):|\bFatal error\b|\bBad file format\b")


def engine_says(p, container: str) -> str | None:
    """The last error in an engine's own log: why it does not come up. Not that it is on its way."""
    r = p.run(["docker", "logs", "--tail", "40", container], check=False, timeout=20)
    said = [ln.strip() for ln in f"{r.stdout or ''}\n{r.stderr or ''}".splitlines() if SAYS.search(ln) and "the database system is " not in ln]
    return redaction.redact(said[-1])[:240] if r.returncode == 0 and said else None


def stop(p, ctx, name: str, who: str = "cli", confirm: str = "") -> dict:
    """Stop a service on purpose and keep it stopped: a fresh backup first, then a clean shutdown. The data volume,
    keys and backups stay; boot leaves it alone, backups skip it (nothing changes while it is down), the doctor
    reports it as stopped instead of down, and its memory goes back to the budget until `start` admits it again. With its name
    typed (`confirm`) also under its apps, and one that no backup can be made of: a damaged database could not be stopped at all."""
    svc = load(ctx, name) or {}
    if not svc:
        raise ServiceError(f"no service {name!r}")
    users, sure = bound_apps(ctx, name, p), confirm == name
    if users and not sure:
        raise ServiceError(f"{name} is in use by {', '.join(users)}: stop those first (pctl destroy APP ENV keeps their releases), or they "
                           f"lose their data mid-request. To stop it under them: pctl service stop {name} --confirm {name}")
    bk = None
    if p.container_running(svc["container"]):
        try:
            bk = backup(p, ctx, name)
        except Exception as e:  # noqa: BLE001 - it stops only with a backup of its last state, or when its owner says so
            if not sure:
                raise ServiceError(f"{name}: not stopped, the backup before stopping failed: {e}. To stop it without one: pctl service stop {name} "
                                   f"--confirm {name}. If its data is damaged: pctl service restore {name} --replace") from e
    if svc["kind"] == "supabase":
        import supabase as _sb
        _sb.stop_components(p, svc)
    p.run(["docker", "stop", "-t", "120", svc["container"]], check=False)     # a clean shutdown checkpoint, never a kill
    svc = load(ctx, name) or svc                                                # the backup recorded last_backup
    svc["stopped"] = {"ts": p.iso(), "by": who}
    save(p, ctx, svc)
    ctx.event("service.stopped", service=name, by=who)
    if svc.get("public") and hasattr(p, "publish_planes"):
        p.publish_planes(ctx)                       # its public name answers 503 "stopped", not a 502
    return {"stopped": name, "backup": (bk or {}).get("ts"), "memory_freed": svc["memory"],
            "start_again": f"pctl service start {name}"}


def bound_apps(ctx, name: str, p) -> list[str]:
    out = []
    for app, env in p.all_active(ctx):
        act = ctx.active(app, env)
        spec = p.stored_spec(ctx, app, env, act["release"]) if act else None
        if spec is None and (ctx.env_dir(app, env) / "active.json").exists():
            out.append(f"{app}/{env} (its release's files cannot be used, so what it binds is unknown: pctl doctor)")   # fail closed
        for b in ((spec or {}).get("meta", {}).get("bindings") or {}).values():
            if b.get("service") == name:
                out.append(f"{app}/{env}")
    return sorted(set(out))


def plane_owners(ctx, name: str, p) -> list[str]:
    """Scopes (<app>_<env>) whose ACTIVE release binds this Supabase plane with a privileged output (a secret key,
    the database URL): the plane's owner, and nobody else, while one exists."""
    import supabase as _sb
    out = []
    for app, env in p.all_active(ctx):
        act = ctx.active(app, env)
        spec = p.stored_spec(ctx, app, env, act["release"]) if act else None
        if spec is None and (ctx.env_dir(app, env) / "active.json").exists():
            out.append(role_name(app, env))   # a refused release keeps what it held until someone looks (fail closed)
        for b in ((spec or {}).get("meta", {}).get("bindings") or {}).values():
            if b.get("service") == name and _sb.privileged_outputs(b.get("outputs")):
                out.append(b.get("role") or role_name(app, env))
    return sorted(set(out))


def _drop_volume(p, name: str) -> None:
    """Gone afterwards, whether this run removed it or the one before that was cut off."""
    if p.run(["docker", "volume", "inspect", name], check=False).returncode == 0:
        p.run(["docker", "volume", "rm", name])


def not_in_repository(p, ctx, name: str) -> str | None:
    """Why the last backup's snapshots cannot be counted on, asked of the repository itself; None when all are there."""
    man = last_backup_manifest(ctx, name)
    ids = {str(x) for it in (man or {}).get("items") or [] for x in (it.get("snapshot"), *[v.get("snapshot") for v in (it.get("parts") or {}).values()]) if x}
    ids |= {str(x) for x in [(man or {}).get("roles_snapshot")] if x}         # all there is of an engine nobody used yet
    if not ids:
        return "its last backup names no snapshot"
    try:
        r = p.run(["restic", "snapshots", "--json", "--no-lock", *sorted(ids)], env=stored_in(p, ctx, man), check=False, timeout=300)
        got = [str(s.get("id")) for s in json.loads(r.stdout or "[]") or []] if r.returncode == 0 else None
    except Exception as e:  # noqa: BLE001 - a repository that does not answer proves nothing
        return f"the repository could not be asked for its last backup ({p.redact(str(e))[:160]})"
    if got is None:
        return f"the repository could not be asked for its last backup ({p.redact((r.stderr or '').strip())[-160:]})"
    lost = [i[:8] for i in sorted(ids) if not any(g.startswith(i) for g in got)]
    return f"the repository does not hold its last backup ({', '.join(lost)})" if lost else None


def reset(p, ctx, name: str, confirm: str, who: str = "cli") -> dict:
    """Empty a Supabase plane for a fresh import, keeping what apps are built against: the API and JWT keys, role
    passwords, the TLS root and the deployed functions. The step between an import rehearsal and the final import:
    an app that bakes the publishable key into its build needs no rebuild. Refused while an app is bound (it would
    empty a database in use); a backup is taken first, so the copy being thrown away stays recoverable."""
    import supabase as _sb
    svc = load(ctx, name)
    if not svc or svc["kind"] != "supabase":
        raise ServiceError("reset: needs a supabase service")
    if confirm != name:
        raise ServiceError("type the service name to confirm")
    users = bound_apps(ctx, name, p)
    if users:
        raise ServiceError(f"still bound by {', '.join(users)}: a reset would empty a database in use")
    t0 = time.time()
    bk = svc.get("resetting")
    if not isinstance(bk, dict):
        bk = backup(p, ctx, name)
        if not bk.get("ok"):
            raise ServiceError("reset refused: the backup taken first did not succeed")
        svc = load(ctx, name)
        svc["resetting"] = {k: bk.get(k) for k in ("ts", "ok", "seconds")}      # cut off after this, the engine that could be backed
        save(p, ctx, svc)                                                   # up again may be gone: the same command goes on
    comps = svc.get("components") or []
    _sb.stop_components(p, svc)
    _sb.remove_components(p, svc)
    p.run(["docker", "stop", "-t", "120", svc["container"]], check=False)
    p.run(["docker", "rm", "-f", svc["container"]], check=False)
    vols = _sb.volumes(svc)
    labels = ["--label", "paas.platform=true", "--label", "paas.stateful=supabase", "--label", f"paas.service-name={name}"]
    for key in ("data", "config") + (("storage",) if "storage" in comps else ()):
        _drop_volume(p, vols[key])
        p.run(["docker", "volume", "create", *labels, *(["--label", "paas.backup=true"] if key == "storage" else []), vols[key]])
    admin = _open(p, ctx, secret_dir(ctx) / name / "admin.age").strip()
    _sb.init_engine(p, svc, vols, admin, name=f"paas-svcinit-{name}")
    _sb.seal_root_key(sys.modules[__name__], p, ctx, svc)
    if "storage" in comps:
        t = _sb.COMPONENTS["storage"]["uid"]
        p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "-v", f"{vols['storage']}:/d",
               "--entrypoint", "chown", _sb.COMPONENTS["tls"]["image"], f"{t}:{t}", "/d"])
    (state_dir(ctx) / name / "catchup-baseline.json").unlink(missing_ok=True)    # it described the rows just removed
    svc = load(ctx, name)
    svc.pop("resetting", None)
    svc["last_reset"] = {"ts": p.iso(), "by": who, "backup_ts": bk.get("ts")}
    save(p, ctx, svc)
    start(p, ctx, name, wait=180)
    if svc.get("public") and hasattr(p, "publish_planes"):
        p.publish_planes(ctx)
    ctx.event("service.reset", service=name, backup_ts=bk.get("ts"), seconds=round(time.time() - t0, 1), by=who)
    return {"reset": name, "backup": {k: bk.get(k) for k in ("ts", "ok", "seconds")}, "kept": ["keys", "role passwords",
            "tls root", "functions"], "seconds": round(time.time() - t0, 1)}


def volumes_of(p, name: str) -> list[str]:
    """All that holds something of a service: its data, a plane's files, keys and certificate, the archive of its WAL, what it held before a
    restore. Up to 0.26 the first one was named and the others stayed on the disk without a word, the files of a plane's users among them."""
    return sorted((p.run(["docker", "volume", "ls", "-q", "--filter", f"label=paas.service-name={name}"], check=False).stdout or "").split())


def delete(p, ctx, name: str, confirm: str, purge: bool = False, who: str = "cli") -> dict:
    """Stops and removes the container and network; the data volume is KEPT unless purge. Purge needs the
    typed name, no bound apps, and a backup of every database in the last 24 h that the repository holds now (asked,
    not taken from the record: DR-23). A purge that was cut off goes on where it was."""
    svc = load(ctx, name)
    if not svc:
        raise ServiceError(f"no service {name!r}")
    if confirm != name:
        raise ServiceError(f"type the service's name to confirm: pctl service delete {name} --confirm {name}" + (
            " --purge" if purge else f"  (its data is kept, in {', '.join(volumes_of(p, name))}; with --purge it goes too)"))
    users = bound_apps(ctx, name, p)
    if users:
        raise ServiceError(f"still bound by {', '.join(users)}: remove the bindings and deploy first")
    if purge and not svc.get("purging"):
        last = (svc.get("last_backup") or {})
        if not last.get("ok") or not clock.within(last.get("ts"), 86400):
            here = f"run: pctl service backup {name}" if Path(ctx.p["backup_env"]).exists() else "none is configured here"
            raise ServiceError(f"purge refused: no successful backup in the last 24 h ({here}); the data volume would be the only copy. When nobody "
                               f"needs it: pctl service delete {name} --confirm {name}, then docker volume rm {' '.join(volumes_of(p, name))}")
        if last.get("skipped"):
            raise ServiceError(f"purge refused: {', '.join(last['skipped'])} (kept by a point-in-time replace) is in no "
                               f"backup: check it and drop it first (pctl service pitr {name} drop COPY), or keep the volume")
        if gone := not_in_repository(p, ctx, name):
            raise ServiceError(f"purge refused: {gone}; the data volume would be the only copy")
        import formerdata
        if old := [v for x in formerdata.kept(p, name) for v in x["volumes"].values()]:
            raise ServiceError(f"purge refused: what {name} held before a restore is still kept, and it is in no backup. Once nobody needs it: "
                               f"docker volume rm {' '.join(sorted(old))}")
        svc["purging"] = p.iso()                   # from here on it is decided: the engine that could make a backup goes first
        save(p, ctx, svc)
    if svc["kind"] == "supabase":
        import supabase as _sb
        _sb.stop_components(p, svc)
        _sb.remove_components(p, svc)
        __import__("shutil").rmtree(_sb.runtime_dir(ctx, svc), ignore_errors=True)
    p.run(["docker", "rm", "-f", svc["container"]], check=False)
    net_ok = _remove_network(p, svc["network"])
    if svc["kind"] == "supabase" and "egress" in (svc.get("components") or []):
        _remove_network(p, f"{svc['network']}-egress")
    if svc.get("public"):
        _remove_network(p, f"{svc['network']}-pub")
    if svc["kind"] == "s3":                            # its apps' keys leave the memory with it
        __import__("shutil").rmtree(objectstore.keys_dir(ctx, svc).parent, ignore_errors=True)
    if purge:
        _drop_volume(p, svc["volume"])
        p.run(["docker", "volume", "rm", f"paas-svc-{name}-wal"], check=False)     # its point-in-time archive
        if svc["kind"] == "supabase":
            for extra in (f"{svc['container']}-config", f"{svc['container']}-tls", f"{svc['container']}-storage",
                          f"{svc['container']}-functions"):
                p.run(["docker", "volume", "rm", extra], check=False)
        import svcrestore                              # so is what a restore that was cut off had made of it
        svcrestore.note_path(ctx, name).unlink(missing_ok=True)
    making.done(ctx, "create", name)
    # a purge has one time however often it was cut off: its sealed credentials, without which its backups cannot be put back,
    # stay beside its record under the same name (`pctl service restore NAME`)
    at = clock.epoch(svc.get("purging")) if purge else None
    retired = state_dir(ctx) / f".retired-{name}-{int(at or time.time())}"
    if purge and (secret_dir(ctx) / name).is_dir():
        (secret_dir(ctx) / name).rename(secret_dir(ctx) / retired.name)
    (state_dir(ctx) / name).rename(retired)
    __import__("svcrecord").forget(ctx, name)
    if svc.get("public") and hasattr(p, "publish_planes"):
        p.publish_planes(ctx)                       # the front door forgets the public name
    ctx.event("service.deleted", service=name, purge=purge, volume_kept=not purge, network_removed=net_ok, by=who)
    kept = [] if purge else volumes_of(p, name)
    return {"deleted": name, "volume": None if purge else svc["volume"], "record": str(retired), "network_removed": net_ok, **({"next": [
        f"pctl service restore {name} --kept  (brings it back)", f"docker volume rm {' '.join(kept)}  (its data, once nobody needs it)"]} if kept else {})}


def ensure_network(p, ctx, svc: dict) -> bool:
    """The service's own network, as create made it, made again from its record when it is gone: a machine that takes
    over, an installation that was removed with its data kept (host/uninstall.sh), `docker network prune`. True when it was made now."""
    if p.run(["docker", "network", "inspect", svc["network"]], check=False).returncode == 0:
        return False
    import svcrestore
    svcrestore.own_subnet(sys.modules[__name__], p, ctx, svc)
    p.run(["docker", "network", "create", "--internal", *making.subnet(svc["subnet"]), "--label", "paas.platform=true", "--label",
           f"paas.stateful={svc['kind']}", "--label", f"paas.service-name={svc['name']}", svc["network"]])
    return True


def _remove_network(p, net: str) -> bool:
    """Detach whatever is still attached (stopped or orphaned containers), then remove the network."""
    r = p.run(["docker", "network", "inspect", "-f", "{{range .Containers}}{{.Name}} {{end}}", net], check=False)
    if r.returncode != 0:
        return True                                    # already gone
    for c in r.stdout.split():
        p.run(["docker", "network", "disconnect", "-f", net, c], check=False)
    return p.run(["docker", "network", "rm", net], check=False).returncode == 0


# --------------------------------------------------------------------------- engine access

def _exec(p, svc, sql: str, db: str = "postgres", timeout: int = 60) -> str:
    """As the superuser. In an app's database that is for the catalogue alone: what reads a row of it, or a name the app may have given, runs what the
    app wrote with these rights (pgrights.reading is for that)."""
    # the Supabase engine's `postgres` role is not a superuser: platform work there runs as supabase_admin
    plane = svc.get("kind") == "supabase"
    user = ["-h", "/var/run/postgresql", "-U", "supabase_admin"] if plane else ["-U", "postgres"]
    return p.run(["docker", "exec", "-i", *([] if plane else pgrights.pinned()), svc["container"], "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", *user,
                  "-d", db, "-At", "-F", "\t"], input=sql, timeout=timeout).stdout


def _with(**extra) -> dict:
    return {**os.environ, **extra}


def _vk(p, ctx, svc, *args, timeout: int = 60) -> str:
    admin = _open(p, ctx, secret_dir(ctx) / svc["name"] / "admin.age").strip()
    # the secret travels in the environment (`-e NAME` copies it from ours), never on a command line in /proc
    return p.run(["docker", "exec", "-e", "REDISCLI_AUTH", svc["container"], "valkey-cli", "--no-auth-warning",
                  "--user", "paas-admin", *args], timeout=timeout, env=_with(REDISCLI_AUTH=admin)).stdout


def _q(ident: str) -> str:
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,62}", ident):
        raise ServiceError(f"invalid identifier {ident!r}")
    return '"' + ident + '"'


ROLE_PARTS_RE = re.compile(r"(.+)_(pr_[0-9]{1,6}|[a-z][a-z0-9]{0,15})")     # role_name(app, env): <app>_<env>


def role_app(role: str) -> str | None:
    """The app part of a role role_name() made (`shop_eu` of `shop_eu_production`, `shop` of `shop_pr_7`): app names
    map '-' to '_', and environment names hold no separator but a preview's `pr-<n>`, so the split is unique."""
    m = ROLE_PARTS_RE.fullmatch(role or "")
    return m.group(1) if m else None


def database_owner(p, svc: dict, db: str) -> str | None:
    """Who owns a database, from PostgreSQL's own catalogue (never from the service record, which the broker can
    write and which a binding used to overwrite); None when there is no such database."""
    _q(db)
    return _exec(p, svc, f"SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = '{db}'").strip() or None


def databases_since(ctx, bindings: dict) -> dict[str, str | None]:
    """{binding: since when its database is there, None where that is not known}: what was done before is not in it. A cache is no database."""
    out: dict[str, str | None] = {}
    for name, b in bindings.items():
        svc = load(ctx, b["service"]) or {}
        if svc.get("kind") == "supabase":
            out[name] = svc.get("created")
        elif svc.get("kind") in DATABASES:
            out[name] = ((svc.get("databases") or {}).get(b.get("database")) or {}).get("made")
    return out


def _bind_pg(p, svc: dict, b: dict, pw: str) -> bool:
    """The database and the login of one app environment. Whether the database was made now."""
    role, db = _q(b["role"]), _q(b["database"])
    # An app's paas.toml names its databases (`database`), so a name says nothing about whose a database is: an
    # existing database is bound only by the role that owns it, and a seed comes only from a database one of the
    # same app's environments owns. Asked of PostgreSQL before anything is created or granted.
    owner = database_owner(p, svc, b["database"])
    if owner is not None and owner != b["role"]:
        raise ServiceError(f"database {b['database']} in {svc['name']} belongs to {owner}, not to {b['role']}: an app "
                           "binds only databases of its own (give this binding another `database` in paas.toml)")
    if owner is None and b.get("seed"):
        src = database_owner(p, svc, b["seed"])
        if src is not None and (role_app(src) is None or role_app(src) != role_app(b["role"])):
            raise ServiceError(f"seed: {b['seed']} in {svc['name']} belongs to {src}, another app (or not to an "
                               f"environment of this one): {b['role']} starts only from its own app's databases")
    conns = max(5, int(pg_settings(mb(p, svc["memory"]))["max_connections"]) // 2)
    _exec(p, svc, f"""
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{b['role']}') THEN
    CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION CONNECTION LIMIT {conns};
  END IF;
END $$;
ALTER ROLE {role} PASSWORD '{pw}';
""")
    fresh = not _exec(p, svc, f"SELECT 1 FROM pg_database WHERE datname = '{b['database']}'").strip()
    import seeding
    if fresh and (seeded := seeding.database(sys.modules[__name__], p, svc, b)):
        p.log("info", "database seeded", service=svc["name"], database=b["database"], **seeded)
    _exec(p, svc, f"REVOKE ALL ON DATABASE {db} FROM PUBLIC; GRANT CONNECT, TEMPORARY ON DATABASE {db} TO {role};")
    _exec(p, svc, "CREATE EXTENSION IF NOT EXISTS pg_stat_statements WITH SCHEMA public;", db=b["database"])
    return bool(fresh)


def ensure_binding(p, ctx, b: dict, who: str = "deploy") -> dict:
    """Idempotent: database + role for one app environment; credentials generated once, sealed on disk."""
    svc = load(ctx, b["service"])
    if not svc:
        raise ServiceError(f"binding to unknown service {b['service']!r} (create it first: pctl service create)")
    if b.get("kind") and b["kind"] != svc["kind"]:
        raise ServiceError(f"service {b['service']} is {svc['kind']}, binding expects {b['kind']}")
    speaks = "postgres" if svc["kind"] == "supabase" else svc["kind"]
    if b.get("scheme") and speaks in SCHEMES and not SCHEMES[speaks].fullmatch(b["scheme"]):       # known only here when the binding names no kind
        raise ServiceError(f"binding to {b['service']}: its address begins with {SCHEME_WORDS[speaks]}, not with {b['scheme']} (scheme in paas.toml)")
    if svc["kind"] == "supabase":
        # The whole data plane belongs to one app environment, the one holding a key to all of it (secret key,
        # database URL); no per-app role or database is created. Others may only read what is public (URL,
        # publishable key, CA): a media host serving the owner's public buckets. A recorded owner whose active
        # release no longer binds the plane that way has let go of it.
        import supabase as _sb
        scope = b["role"]                              # <app>_<env>, as role_name() builds it
        cur = svc.get("bound_to") or {}
        if _sb.privileged_outputs(b.get("outputs")):
            owner = cur.get("scope")
            if owner and owner != scope and owner in plane_owners(ctx, svc["name"], p):
                raise ServiceError(f"supabase service {svc['name']} already serves {owner}; one data plane per app "
                                   "environment (another app may bind it for public outputs only: url, publishable_key, anon_key)")
            svc["bound_to"] = {"scope": scope, "since": cur.get("since") if cur.get("scope") == scope else p.iso()}
        else:
            svc["readers"] = sorted(set(svc.get("readers") or []) | {scope})
        save(p, ctx, svc)
        return {"service": svc["name"], "database": "postgres", "role": "(Supabase roles)"}
    cred = secret_dir(ctx) / svc["name"] / "roles" / f"{b['role']}.age"
    if not cred.exists():
        _seal(p, ctx, cred, _password())
    pw = _open(p, ctx, cred).strip()
    if svc["kind"] in DATABASES:
        fresh = mariadb.bind(sys.modules[__name__], p, svc, b, pw) if svc["kind"] == "mariadb" else _bind_pg(p, svc, b, pw)
        was = svc["databases"].get(b["database"], {})
        made = p.iso() if fresh else was.get("made")               # only where it is known: this is what databases_since goes by
        svc["databases"][b["database"]] = {"role": b["role"], "created": was.get("created") or p.iso(), "checks": b.get("checks") or [], **({"made": made} if made else {})}
    elif svc["kind"] == "s3":
        objectstore.bind(sys.modules[__name__], p, ctx, svc, b)
        svc["databases"][b["database"]] = {"created": p.iso(), **svc["databases"].get(b["database"], {}), "role": b["role"], "bucket": objectstore.bucket(b["database"])}
    else:
        roles = {f.stem: _open(p, ctx, f).strip() for f in (secret_dir(ctx) / svc["name"] / "roles").glob("*.age")}
        roles["paas-admin"] = _open(p, ctx, secret_dir(ctx) / svc["name"] / "admin.age").strip()
        p.run(["docker", "exec", "-i", svc["container"], "sh", "-c", "cat > /data/users.acl.new && mv /data/users.acl.new /data/users.acl"],
              input=valkey_acl(roles))
        _vk(p, ctx, svc, "ACL", "LOAD")
        svc["databases"][b["role"]] = {"role": b["role"], "created": p.iso()}
    save(p, ctx, svc)
    return {"service": svc["name"], "database": b["database"], "role": b["role"]}


def delivered(name: str, b: dict, kind: str, ip: str, password: str, public: str | None = None) -> dict[str, str]:
    """What an app gets of a binding to a database or a cache: its address, or the parts its `outputs` ask for. Of a store: the parts, with the
    address its public name has (`public`; None in a rehearsal, where nothing has one)."""
    if kind == "s3":
        redaction.names(b["role"], ip)
        try:
            return objectstore.deliver(name, b, ip, password, f"http://{ip}:{objectstore.PORT}" if public is None else public)
        except ValueError as e:
            raise ServiceError(str(e)) from e
    redaction.names(b["role"], b["database"], ip)
    url = begins_with(connection_url(kind, ip, b["role"], password, b["database"]), b)
    return {name: url} if not bindparts.asked(b) else bindparts.deliver(b["outputs"], url, ip, CATALOG[kind]["port"], b["role"], password, b["database"])


def binding_secrets(p, ctx, bindings: dict) -> tuple[dict, dict]:
    """Docker-free (boot path): {NAME: url} for file injection, {NAME: url} for env injection."""
    files, envs, cas = {}, {}, []
    for name, b in (bindings or {}).items():
        svc = load(ctx, b["service"])
        if svc and svc["kind"] == "supabase":
            import supabase as _sb
            outs = b.get("outputs") or _sb.parse_outputs(name, None)[0]
            vals = {n: begins_with(v, b) for n, v in _sb.bind_outputs(sys.modules[__name__], p, ctx, svc, outs).items()}
            (envs if b.get("inject") == "env" else files).update(vals)
            ca = _sb.ca_cert(sys.modules[__name__], ctx, svc)
            if not ca:
                raise ServiceError(f"binding {name}: {svc['name']} has no CA certificate yet (pctl service start {svc['name']})")
            cas.append(ca)
            continue
        cred = secret_dir(ctx) / b["service"] / "roles" / f"{b['role']}.age"
        if not svc or not cred.exists():
            raise ServiceError(f"binding {name}: service {b['service']} or its credentials are missing")
        pw = _open(p, ctx, cred).strip()
        (envs if b.get("inject") == "env" else files).update(delivered(name, b, svc["kind"], svc["ip"], pw, objectstore.public_url(svc)))
    if cas:                       # one bundle for NODE_EXTRA_CA_CERTS (or the runtime's equivalent): public data
        import supabase as _sb
        files[_sb.CA_BUNDLE] = "".join(sorted(set(cas)))
    return files, envs


SEED_DUMP = ["pg_dump", "-U", "postgres", "--no-owner", "--no-privileges", "--no-publications", "--no-subscriptions",
             "--no-security-labels", "--no-comments"]
JOBS_OFF = """DO $$ BEGIN
  IF pg_catalog.to_regclass('cron.job') IS NOT NULL THEN
    BEGIN EXECUTE 'UPDATE cron.job SET active = false'; EXCEPTION WHEN undefined_column THEN NULL; END;
  END IF;
END $$;
"""


def seed_copy(p, svc: dict, src: str, dst: str, role: str, timeout: int = 1800, fresh: bool = False, into: dict | None = None) -> dict:
    """Fill a new preview database with a copy of another environment's database (schema and rows), in one
    transaction: made by the preview's role (pgload.own), without the source's owners or grants, and with the copied scheduled
    jobs (cron.job rows, run by paas-db-jobs) switched off, so a preview never sends what production schedules.
    `into`: another engine that holds `dst` (a rehearsal's own)."""
    for ident in (src, dst, role):
        _q(ident)                                        # identifiers only: they reach SQL and a command line
    if not fresh and (not PREVIEW_DB_RE.search(dst) or not PREVIEW_DB_RE.search(role)):
        raise ServiceError(f"seed_copy writes preview databases or databases created just now only, not {dst!r}")
    if src == dst and into is None:
        raise ServiceError("seed: a database cannot be copied into itself")
    to = into or svc
    if _exec(p, to, "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN "
                     "('r','p','v','m','S') AND n.nspname NOT IN ('pg_catalog','information_schema') AND "
                     "n.nspname NOT LIKE 'pg_toast%'", db=dst).strip() not in ("", "0"):
        raise ServiceError(f"seed: {dst} already holds tables; a seed only fills a new, empty database")
    if not _exec(p, svc, f"SELECT 1 FROM pg_database WHERE datname = '{src}'").strip():
        raise ServiceError(f"seed: there is no database {src} in {svc['name']} to copy")
    t0 = time.time()
    try:
        n = pgload.own(sys.modules[__name__], p, to, dst, ["docker", "exec", svc["container"], *SEED_DUMP, "-d", src], role, JOBS_OFF, timeout)
    except (ServiceError, p.PctlError) as e:
        raise ServiceError(f"seed: copying {src} into {dst} failed: {e}") from None
    return {"source": src, "bytes": n, "seconds": round(time.time() - t0, 1)}


def drop_env_databases(p, ctx, app: str, env: str) -> list[str]:
    """Remove what a preview's bindings created in each database service: its databases (connections ended), its
    role and its sealed password. Preview environments only: a regular environment's data is never dropped here."""
    if not p.PREVIEW_RE.match(env):
        raise ServiceError(f"{app}/{env} is not a preview: its databases are never dropped automatically")
    role = role_name(app, env)
    if not PREVIEW_DB_RE.search(role):
        raise ServiceError(f"unexpected preview role {role!r}")
    out = []
    for svc in all_services(ctx):
        if svc.get("kind") not in PER_PREVIEW:
            continue
        cred = secret_dir(ctx) / svc["name"] / "roles" / f"{role}.age"
        dbs = sorted(d for d, info in (svc.get("databases") or {}).items() if (info or {}).get("role") == role)
        if not dbs and not cred.exists():
            continue
        if svc["kind"] == "mariadb":
            for d in mariadb.drop_env(p, svc, role, dbs, lambda d: bool(PREVIEW_DB_RE.search(d))):
                svc["databases"].pop(d, None)
                out.append(f"{svc['name']}/{d}")
            cred.unlink(missing_ok=True)
            save(p, ctx, svc)
            continue
        if svc["kind"] == "s3":
            cred.unlink(missing_ok=True)                 # its key first: nothing is written into what goes
            objectstore.materialize(sys.modules[__name__], p, ctx, svc)
            out += [f"{svc['name']}/{n}" for n in objectstore.drop_env(p, svc, role, dbs)]
            svc["databases"] = {d: v for d, v in svc["databases"].items() if d not in dbs}
            save(p, ctx, svc)
            continue
        # and what its deploy had made when it was cut off, before the record named it
        dbs += sorted(set(_exec(p, svc, f"SELECT datname FROM pg_database WHERE pg_get_userbyid(datdba) = '{role}'").split()) - set(dbs))
        for d in dbs:
            if not PREVIEW_DB_RE.search(d) and not d.startswith("seeding_"):
                continue                                 # never anything but the preview's own copies
            _exec(p, svc, f"DROP DATABASE IF EXISTS {_q(d)} WITH (FORCE)", timeout=120)
            svc["databases"].pop(d, None)
            out.append(f"{svc['name']}/{d}")
        _exec(p, svc, f"DROP ROLE IF EXISTS {_q(role)}")
        cred.unlink(missing_ok=True)
        save(p, ctx, svc)
    return out


# --------------------------------------------------------------------------- backups and drills

def _start(src: list[str], env=None):
    """A program whose output is about to be read, piece by piece (_pipe)."""
    import subprocess
    return subprocess.Popen(resticcmd.argv(src, env), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)


def _pipe(src, dst: list[str], src_env=None, dst_env=None, timeout: int = 7200, through=None) -> tuple[str, int, bytes]:
    """Stream src's stdout into dst's stdin in 1 MiB chunks (constant memory, any database size), or in the pieces that
    through(stdout) makes of it; `src` is a command, or one that was started already (_start). dst's stdout/stderr and src's stderr are drained by threads, so neither side can block the other.
    Returns (sha256 of the stream, bytes, dst stdout); raises if either side fails. A source that failed, or gave
    nothing, is not allowed to look complete: dst is stopped before its input ends, so restic stores no snapshot of half
    a dump under the tags of a whole one (0.26)."""
    import subprocess
    import threading
    a, dst = _start(src, src_env) if isinstance(src, list) else src, resticcmd.argv(dst, dst_env)
    b = subprocess.Popen(dst, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dst_env)
    bufs = {"out": b"", "berr": b"", "aerr": b""}

    def drain(stream, key):
        bufs[key] = stream.read()
    threads = [threading.Thread(target=drain, args=(b.stdout, "out"), daemon=True),
               threading.Thread(target=drain, args=(b.stderr, "berr"), daemon=True),
               threading.Thread(target=drain, args=(a.stderr, "aerr"), daemon=True)]
    for t in threads:
        t.start()
    h, n, gone = hashlib.sha256(), 0, False
    try:
        for chunk in through(a.stdout) if through else iter(lambda: a.stdout.read(1 << 20), b""):
            unittime.going_on()
            h.update(chunk)
            n += len(chunk)
            b.stdin.write(chunk)
        unittime.allow(timeout)                        # for what is still to do: PostgreSQL makes the indexes last
        a.wait(timeout=timeout)
        if a.returncode != 0 or not n:
            b.terminate()                              # restic removes its lock and ends without a snapshot, once its
            time.sleep(0.2)                            # input has ended too: with that open it was waited for in vain
    except BrokenPipeError:                            # dst died early: its exit code says why
        gone = True
        a.stdout.close()                               # nobody reads src any more: left alone it waited on a full pipe
        a.terminate()                                  # until the unit's timeout (0.26)
    finally:
        try:
            b.stdin.close()
        except BrokenPipeError:
            pass
    try:
        a.wait(timeout=timeout)
        b.wait(timeout=timeout)
    finally:
        for x in (a, b):
            if x.poll() is None:
                x.kill()
    for t in threads:
        t.join(timeout=30)
    for f in (a.stdout, a.stderr, b.stdout, b.stderr):
        f.close()
    if not n and a.returncode == 0:
        raise ServiceError(f"stream failed: {a.args[0]} ended without an error and gave nothing: {_cause(bufs['aerr'])}")
    if a.returncode != 0 or b.returncode != 0:         # the side that failed, not the one that was stopped for it
        cmd, rc, err = (dst, b.returncode, bufs["berr"]) if gone or a.returncode == 0 else (a.args, a.returncode, bufs["aerr"])
        raise ServiceError(f"stream failed: {cmd[0]} rc={rc}: {_cause(err)}")
    return h.hexdigest(), n, bufs["out"]


def _cause(err: bytes) -> str:
    """The lines of a program's stderr that say why it failed. pg_dump writes the query and its details after them,
    restic its progress: the end of the text alone left the cause out."""
    lines = [x.strip() for x in err.decode(errors="replace").replace("\r", "\n").splitlines() if x.strip()]
    said = [x for x in lines if re.search(r"error|fatal|panic", x, re.IGNORECASE)]
    return " | ".join(said or lines[-3:])[:240]


def _restic(p, ctx, args: list[str], input=None, binary=False, timeout=3600, env=None):
    return p.run(["restic", *args], env=env or p.backup_env(ctx), input=input, binary=binary, timeout=timeout)


def databases_open(p, svc: dict) -> list[str]:
    """Every database of an engine that somebody can open, its own among them where a person may have used it."""
    if svc.get("kind") == "mariadb":
        return sorted(mariadb.databases(p, svc))
    return sorted(_exec(p, svc, "SELECT datname FROM pg_database WHERE datallowconn AND NOT datistemplate;").split())


def database_bytes(p, svc: dict, db: str | None = None) -> int:
    """How much a database takes on disk, or all of them together; 0 for one that is not there."""
    if svc.get("kind") == "mariadb":
        return mariadb.size(p, svc["container"], db)
    where = f"WHERE datname = '{db}'" if db else ""
    return int(_exec(p, svc, f"SELECT coalesce(sum(pg_database_size(datname)), 0) FROM pg_database {where}").strip())


def table_counts(p, svc, db: str) -> dict:
    """{table: rows}, read by whoever may do no more than that (pgrights)."""
    if svc.get("kind") == "mariadb":
        return mariadb.table_counts(p, svc["container"], db)
    with pgrights.reading(sys.modules[__name__], p, svc, db) as r:
        return _counts(r.q)


def _counts(q) -> dict:
    asked = q("SELECT coalesce(jsonb_agg(format('SELECT %L, count(*) FROM %I.%I', format('%I.%I', n.nspname, c.relname), n.nspname, c.relname) "
              "ORDER BY n.nspname, c.relname), '[]')::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
              "WHERE c.relkind IN ('r','p') AND n.nspname NOT IN ('pg_catalog','information_schema')")
    counts, one = {}, json.loads(asked)
    for i in range(0, len(one), 500):                  # every table, in chunks: a restore's proof reads all of them
        counts.update({t: n for t, n in json.loads(q("SELECT jsonb_agg(jsonb_build_array(t, n))::text FROM (" + " UNION ALL ".join(one[i:i + 500]) + ") x(t, n)"))})
    return counts


# --------------------------------------------------------------------------- recovery proofs

# Fixed output settings: the same engine image renders every value identically on both sides.
FP_SET = ("SET TimeZone = 'UTC'; SET DateStyle = 'ISO, YMD'; SET IntervalStyle = 'postgres'; "
          "SET extra_float_digits = 3; SET bytea_output = 'hex'; SET statement_timeout = '30min';")
_USER_NS = "n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'"

# Content: per table (and populated materialized view) "rows:sum of 64-bit row hashes". The sum is order
# independent, so a restore that writes rows in a different physical order still matches exactly.
FP_DATA = f"""
SELECT coalesce(jsonb_object_agg(t, v), '{{}}')::text FROM (
  SELECT format('%I.%I', n.nspname, c.relname) AS t,
         (xpath('/row/v/text()', query_to_xml(format(
            'SELECT count(*)::text || '':'' || coalesce(sum((''x'' || left(md5(r::text), 16))::bit(64)::bigint), 0)::text AS v FROM %I.%I AS r',
            n.nspname, c.relname), false, true, '')))[1]::text AS v
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'm') AND (c.relkind <> 'm' OR c.relispopulated) AND {_USER_NS}) x"""

FP_SEQUENCES = """
SELECT coalesce(jsonb_object_agg(format('%I.%I', schemaname, sequencename), coalesce(last_value::text, 'unset')), '{}')::text
FROM pg_sequences WHERE schemaname !~ '^pg_'"""


def _section(sql_items: str) -> str:
    return f"(SELECT jsonb_build_array(count(*), md5(coalesce(string_agg(x, '|' ORDER BY x), ''))) FROM ({sql_items}) s)"


# Schema, per section [items, md5]: a mismatch names the section that differs.
PG_SCHEMA_SECTIONS = {
    "columns": f"""SELECT format('%I.%I.%I %s notnull=%s default=%s', n.nspname, c.relname, a.attname, format_type(a.atttypid, a.atttypmod),
        a.attnotnull, coalesce(pg_get_expr(d.adbin, d.adrelid), '')) AS x FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
        WHERE a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r', 'p', 'v', 'm', 'f') AND {_USER_NS}""",
    "constraints": f"""SELECT format('%I.%I %I %s', n.nspname, c.relname, co.conname, pg_get_constraintdef(co.oid)) AS x
        FROM pg_constraint co JOIN pg_class c ON c.oid = co.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE {_USER_NS}""",
    "indexes": "SELECT format('%s.%s %s', schemaname, indexname, indexdef) AS x FROM pg_indexes WHERE schemaname !~ '^pg_' AND schemaname <> 'information_schema'",
    "views": f"""SELECT format('%I.%I %s %s', n.nspname, c.relname, c.relkind, md5(pg_get_viewdef(c.oid))) AS x FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('v', 'm') AND {_USER_NS}""",
    "functions": f"""SELECT format('%I.%I(%s) %s %s %s', n.nspname, p.proname, pg_get_function_identity_arguments(p.oid), p.prokind,
        l.lanname, md5(coalesce(p.prosrc, ''))) AS x FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        JOIN pg_language l ON l.oid = p.prolang WHERE {_USER_NS}""",
    "triggers": "SELECT pg_get_triggerdef(t.oid) AS x FROM pg_trigger t WHERE NOT t.tgisinternal",
    "types": f"""SELECT format('%I.%I %s %s %s', n.nspname, t.typname, t.typtype, format_type(t.typbasetype, t.typtypmod),
        (SELECT string_agg(e.enumlabel, ',' ORDER BY e.enumsortorder) FROM pg_enum e WHERE e.enumtypid = t.oid)) AS x
        FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.typtype IN ('e', 'd') AND {_USER_NS}""",
    "extensions": "SELECT format('%s %s', extname, extversion) AS x FROM pg_extension",
    "policies": """SELECT format('%s.%s %s %s %s %s %s|%s', schemaname, tablename, policyname, permissive, roles::text, cmd,
        coalesce(qual, ''), coalesce(with_check, '')) AS x FROM pg_policies""",
    "row_security": f"""SELECT format('%I.%I rls=%s force=%s', n.nspname, c.relname, c.relrowsecurity, c.relforcerowsecurity) AS x
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r', 'p') AND {_USER_NS}""",
    # An ACL equal to the built-in default (e.g. owner-only after a REVOKE from roles that held nothing) is the default:
    # pg_dump writes nothing for it and a restore leaves it NULL, so both are measured as 'default'.
    "privileges": f"""SELECT format('%I.%I %s owner=%s acl=%s', n.nspname, c.relname, c.relkind, pg_get_userbyid(c.relowner),
        coalesce(nullif(c.relacl, acldefault(CASE c.relkind WHEN 'S' THEN 's' ELSE 'r' END::"char", c.relowner))::text, 'default'))
        AS x FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f') AND {_USER_NS}
        UNION ALL SELECT format('schema %I owner=%s acl=%s', n.nspname, pg_get_userbyid(n.nspowner), coalesce(nullif(n.nspacl, acldefault('n', n.nspowner))::text, 'default'))
        FROM pg_namespace n WHERE {_USER_NS}
        UNION ALL SELECT format('function %I.%I(%s) owner=%s acl=%s', n.nspname, p.proname, pg_get_function_identity_arguments(p.oid),
        pg_get_userbyid(p.proowner), coalesce(nullif(p.proacl, acldefault('f', p.proowner))::text, 'default')) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE {_USER_NS}""",
    "database": """SELECT format('owner=%s acl=%s encoding=%s collate=%s ctype=%s', pg_get_userbyid(datdba), coalesce(datacl::text, 'default'),
        pg_encoding_to_char(encoding), datcollate, datctype) AS x FROM pg_database WHERE datname = current_database()""",
}
FP_SCHEMA = "SELECT jsonb_build_object(" + ", ".join(f"'{k}', {_section(v)}" for k, v in PG_SCHEMA_SECTIONS.items()) + ")::text"      # datastate's
# The same items, each as a short digest (datastate.expand_consistent, 0.25): whether everything one release ran with
# is still there, which a section's count and digest cannot say (an added column and a dropped one keep the count).
FP_ITEMS = "SELECT jsonb_build_object(" + ", ".join(
    f"'{k}', (SELECT coalesce(jsonb_agg(h ORDER BY h), '[]'::jsonb) FROM (SELECT DISTINCT left(md5(x), 8) AS h "
    f"FROM ({v}) s) t)" for k, v in PG_SCHEMA_SECTIONS.items()) + ")::text"


def fp_definition(sections: dict, data_sql: str, seq_sql: str) -> dict:
    """What each fingerprint was measured WITH (a short hash of its query). Recorded in every backup: when a later
    release measures a section differently, a drill can say "not comparable, take a new backup" for exactly that
    section instead of reporting a difference the data never had."""
    h = lambda s: hashlib.sha256(s.encode()).hexdigest()[:12]
    return {"schema": {k: h(v) for k, v in sections.items()}, "data": h(data_sql), "sequences": h(seq_sql)}


def comparable(then: dict | None, now: dict) -> dict:
    """{'recorded': bool, 'schema': [sections measured differently], 'data': bool, 'sequences': bool} (True = changed)."""
    if not then:
        return {"recorded": False, "schema": [], "data": False, "sequences": False}
    return {"recorded": True, "schema": sorted(k for k in now["schema"] if (then.get("schema") or {}).get(k) != now["schema"][k]),
            "data": then.get("data") != now["data"], "sequences": then.get("sequences") != now["sequences"]}


def apply_comparability(cmp: dict, chg: dict) -> dict:
    """A section measured differently is NOT proven - and is named as such, not as a difference."""
    if not chg["recorded"]:
        if not cmp.get("schema_identical", True):
            cmp["note"] = ("this backup predates recorded fingerprint definitions: a section that differs may only be measured "
                           "differently by this release - take a new backup and drill it before concluding the schema changed")
        return cmp
    cmp["not_comparable_sections"] = chg["schema"]
    cmp["different_schema_sections"] = [s for s in cmp.get("different_schema_sections") or [] if s not in chg["schema"]]
    if chg["schema"]:
        cmp["schema_identical"] = False
    if chg["data"]:
        cmp["content_identical"], cmp["not_comparable_content"] = False, True
    if chg["schema"] or chg["data"]:
        cmp["note"] = "measured differently since this backup (a newer release): not comparable, so not proven - take a new backup"
    return cmp

# Cluster-wide: roles with their attributes and a hash of the password verifier (never the verifier itself),
# memberships and per-role settings. Proves that the app's credentials and grants survive a restore.
FP_ROLES = """
SELECT jsonb_build_object(
 'roles', (SELECT coalesce(jsonb_object_agg(rolname, format('super=%s inherit=%s createrole=%s createdb=%s login=%s repl=%s bypassrls=%s conn=%s until=%s pw=%s',
     rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin, rolreplication, rolbypassrls, rolconnlimit,
     coalesce(rolvaliduntil::text, '-'), left(encode(sha256(convert_to(coalesce(rolpassword, ''), 'UTF8')), 'hex'), 16))), '{}')
     FROM pg_authid WHERE rolname !~ '^pg_' AND rolname !~ '""" + pgrights.NAMES + """'),
 'memberships', (SELECT coalesce(jsonb_agg(format('%s>%s admin=%s', pg_get_userbyid(roleid), pg_get_userbyid(member), admin_option)
     ORDER BY 1), '[]') FROM pg_auth_members WHERE pg_get_userbyid(member) !~ '^pg_' AND pg_get_userbyid(member) !~ '""" + pgrights.NAMES + """'),
 -- role-wide settings only: a database's own settings (ALTER DATABASE / ALTER ROLE IN DATABASE ... SET) come back
 -- with that database (pg_restore --create), after this fingerprint is taken in a drill
 'settings', (SELECT coalesce(jsonb_agg(format('%s/%s %s', coalesce(pg_get_userbyid(nullif(setrole, 0)), '*'),
     coalesce((SELECT datname FROM pg_database WHERE oid = setdatabase), '*'), setconfig::text) ORDER BY 1), '[]')
     FROM pg_db_role_setting WHERE setdatabase = 0 AND coalesce(pg_get_userbyid(nullif(setrole, 0)), '') !~ '""" + pgrights.NAMES + """')
)::text"""

# Run as the app's own role, with its own sealed password: can it log in, and read every table it is granted?
APP_ACCESS = f"""
SELECT jsonb_build_object('user', current_user,
 'readable', (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind IN ('r', 'p', 'v', 'm') AND (c.relkind <> 'm' OR c.relispopulated) AND {_USER_NS}
     AND has_table_privilege(c.oid, 'SELECT')),
 'writable', (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind IN ('r', 'p') AND {_USER_NS} AND has_table_privilege(c.oid, 'INSERT')),
 'sequences', (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace     -- CASE: no evaluation-order surprise
     WHERE {_USER_NS} AND CASE WHEN c.relkind = 'S' THEN has_sequence_privilege(c.oid, 'USAGE') ELSE false END),
 'read_all', (SELECT count(*) FROM (SELECT query_to_xml(format('SELECT 1 FROM %I.%I LIMIT 1', n.nspname, c.relname), false, true, '')
     FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind IN ('r', 'p', 'v', 'm') AND (c.relkind <> 'm' OR c.relispopulated) AND {_USER_NS}
     AND has_table_privilege(c.oid, 'SELECT')) x)
)::text"""


# Sequences are not transactional: under concurrent inserts their values are read a moment apart by pg_dump and
# by the fingerprint, so equality is not the invariant. Safety is: every sequence that feeds a column is at or
# ahead of the largest value already in that column (else the app's next insert collides with existing keys).
SEQ_AHEAD = """
SELECT coalesce(jsonb_object_agg(format('%I.%I', sn.nspname, s.relname), jsonb_build_array(
    (SELECT last_value::text FROM pg_sequences ps WHERE ps.schemaname = sn.nspname AND ps.sequencename = s.relname),
    (xpath('/row/m/text()', query_to_xml(format('SELECT max(%I)::text AS m FROM %I.%I', a.attname, tn.nspname, t.relname),
                                        false, true, '')))[1]::text)), '{}')::text
FROM pg_class s JOIN pg_namespace sn ON sn.oid = s.relnamespace
JOIN pg_depend d ON d.objid = s.oid AND d.classid = 'pg_class'::regclass AND d.refclassid = 'pg_class'::regclass AND d.deptype IN ('a', 'i')
JOIN pg_class t ON t.oid = d.refobjid JOIN pg_namespace tn ON tn.oid = t.relnamespace
JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = d.refobjsubid
WHERE s.relkind = 'S' AND format_type(a.atttypid, NULL) IN ('smallint', 'integer', 'bigint')"""


def sequences_behind(ahead: dict) -> list[str]:
    """Sequences whose value is below the largest number already used in their column."""
    bad = []
    for seq, (last, mx) in ahead.items():
        if mx is not None and (last is None or int(last) < int(mx)):
            bad.append(f"{seq} at {last or 'unset'} < max {mx}")
    return sorted(bad)


# What a backup's schema is compared by. The sections above are also what an app's releases are compared by, in one and the
# same database (datastate); between a database and its restored copy PostgreSQL writes the same expression in two ways.
PG_PROOF_SECTIONS = schemaproof.loosened(PG_SCHEMA_SECTIONS)
# Which database this is, and those of its sections as they are before and after a dump and a restore: what an app's release is
# compared by once its database was put back from a backup (datastate.compare, R14-240).
FP_COPY = ("SELECT jsonb_build_object('id', (SELECT system_identifier FROM pg_control_system()) || '/' || (SELECT oid FROM pg_database WHERE "
           "datname = current_database()), 'alike', jsonb_build_object(" +
           ", ".join(f"'{k}', {_section(v)}" for k, v in PG_PROOF_SECTIONS.items() if v != PG_SCHEMA_SECTIONS[k]) + "))::text")


def pg_fp_definition(sections: dict | None = None) -> dict:
    return fp_definition(sections or PG_PROOF_SECTIONS, FP_DATA, FP_SEQUENCES)


def fp_schema(sections: dict) -> str:
    return "SELECT jsonb_build_object(" + ", ".join(f"'{k}', {_section(v)}" for k, v in sections.items()) + ")::text"


def fingerprint(q, sections: dict | None = None) -> dict:
    """{data, sequences, schema} of one database, through q(sql) -> one line (a snapshot session at backup,
    or the restored instance in a drill). Same queries, same settings, same engine image on both sides."""
    return {"data": json.loads(q(FP_DATA)), "sequences": json.loads(q(FP_SEQUENCES)), "schema": json.loads(q(fp_schema(sections or PG_PROOF_SECTIONS)))}


def compare_fingerprints(want: dict, got: dict) -> dict:
    """Exact comparison; mismatches are named (table, sequence, schema section)."""
    data_w, data_g = want.get("data") or {}, got.get("data") or {}
    missing = sorted(set(data_w) - set(data_g))
    differ = sorted(t for t in data_w if t in data_g and data_g[t] != data_w[t])
    extra = sorted(set(data_g) - set(data_w))
    seq_bad = sorted(k for k in set(want.get("sequences") or {}) | set(got.get("sequences") or {})
                     if (want.get("sequences") or {}).get(k) != (got.get("sequences") or {}).get(k))
    sch_bad = sorted(k for k in set(want.get("schema") or {}) | set(got.get("schema") or {})
                     if (want.get("schema") or {}).get(k) != (got.get("schema") or {}).get(k))
    rows = sum(int(v.split(":")[0]) for v in data_w.values())
    return {"tables": len(data_w), "rows": rows, "content_identical": not (missing or differ or extra),
            "missing_tables": missing[:10], "different_tables": differ[:10], "unexpected_tables": extra[:10],
            "sequences_identical": not seq_bad, "different_sequences": seq_bad[:10],
            "schema_identical": not sch_bad, "different_schema_sections": sch_bad}


# something a person made in the engine's own database `postgres`: a relation that is no extension's
OWN_DB_USED = """SELECT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname <> 'information_schema' AND n.nspname !~ '^pg_' AND NOT EXISTS (SELECT 1 FROM pg_depend d
 WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e'))::int"""


def databases_of(p, svc: dict) -> tuple[list[str], list[str]]:
    """(the databases of a service a dump takes, those that accept no connections). The second kind is what a
    point-in-time replace keeps beside the recovered database (pitr.py): pg_dump cannot open it, and until 0.25 it
    ended every later backup, stop and export of the whole service. A preview's copy is disposable. The
    engine's own database `postgres` is taken once somebody has put something there: until 0.25 it never was, and a
    person who worked in the database every client opens first had no backup of it, with every backup "ok"."""
    if svc["kind"] == "mariadb":
        return [d for d in mariadb.databases(p, svc) if not PREVIEW_DB_RE.search(d)], []
    rows = [r.partition(" ") for r in _exec(p, svc, "SELECT datallowconn::int || ' ' || datname FROM pg_database WHERE NOT "
                                                    "datistemplate AND datname <> 'postgres' ORDER BY datname").split("\n") if r]
    rows = [r for r in rows if not r[2].startswith("seeding_")]              # half a copy (seeding.filling)
    own = ["postgres"] if _exec(p, svc, OWN_DB_USED).strip() == "1" else []
    return own + [d for on, _, d in rows if on == "1" and not PREVIEW_DB_RE.search(d)], [d for on, _, d in rows if on != "1"]


def rdb_stream(container: str) -> list[str]:
    """The command that writes a Valkey dataset (RDB) to its stdout. The engine sends it over the replication protocol;
    until 0.25 valkey-cli wrote it to /tmp first, a tmpfs inside the engine's own memory limit, so a store about two
    thirds full was killed by its backup every night. REDISCLI_AUTH comes from the caller's environment."""
    return ["docker", "exec", "-e", "REDISCLI_AUTH", container, "valkey-cli", "--no-auth-warning", "--user", "paas-admin",
            "--rdb", "-"]


def _snapshot_id(out: bytes | str) -> str | None:
    text = out.decode() if isinstance(out, bytes) else out
    return next((json.loads(l)["snapshot_id"] for l in text.splitlines() if '"summary"' in l), None)


def backup(p, ctx, name: str) -> dict:
    """Consistent logical backup of every database (pg_dump snapshot) or the Valkey dataset (RDB),
    streamed into the encrypted restic repository; the manifest (tables, row counts, sizes) is kept for drills.

    One database that cannot be dumped does not stop the others; the backup of the service then fails all the same,
    with its name: `last_backup` is the last complete one, `backup_failed` the failure since (0.26)."""
    svc = load(ctx, name)
    if not svc:
        raise ServiceError(f"no service {name!r}")
    try:
        env = {**os.environ, **p.backup_env(ctx)}
        resticcmd.ensure_repository(p, env)       # on the first of a month this one may be its first use
        return _backup(p, ctx, name, svc, env)
    except Exception as e:
        svc = load(ctx, name)
        if svc:
            svc["backup_failed"] = {"ts": p.iso(), "error": p.redact(str(e) or type(e).__name__)[-400:]}
            save(p, ctx, svc)
        raise


def dump(p, ctx, name: str, svc: dict, env: dict) -> dict:
    """The dumps themselves, into the repository `env` names, and the record of them: what a load of them is compared with. Nothing is
    written down of it here. An export is such a repository too (openrepo.py): its dumps are plain SQL then."""
    t0, items, failed, skipped, made_snap = time.time(), [], {}, [], None
    if svc["kind"] == "supabase":
        import supabase as _sb
        try:
            items.append(_sb.backup(sys.modules[__name__], p, ctx, svc, env))
        except _sb.SupabaseError as e:
            raise ServiceError(str(e))
        roles_snap, roles_fp = items[0]["parts"]["roles"]["snapshot"], None
    elif svc["kind"] == "postgres":
        dbs, shut = databases_of(p, svc)
        skipped = [d for d in shut if d not in (svc.get("databases") or {})]
        failed = {d: "it accepts no connections (an interrupted pctl service pitr --replace? pctl service pitr "
                     f"{name} resume)" for d in shut if d not in skipped}
        roles = pgrights.without(p.run(["docker", "exec", svc["container"], "pg_dumpall", "-U", "postgres", "--roles-only"], timeout=300).stdout)
        rout = _restic(p, ctx, ["backup", "--stdin", "--stdin-filename", f"services/{name}/roles.sql", "--tag", f"svc:{name}",
                                "--json"], input=roles, env=env)
        roles_snap = _snapshot_id(rout.stdout)
        if resticcmd.export_dir(env):
            made_snap = _snapshot_id(_restic(p, ctx, ["backup", "--stdin", "--stdin-filename", f"services/{name}/databases.sql", "--tag", f"svc:{name}", "--json"],
                                             input=_databases_sql(p, svc, dbs), env=env).stdout)
        try:
            roles_fp = json.loads(_exec(p, svc, FP_SET + FP_ROLES).strip().splitlines()[-1])
        except Exception as e:                         # a proof that cannot be taken is recorded, never faked
            roles_fp = {"error": f"{type(e).__name__}: {str(e)[:160]}"}
        for db in dbs:
            try:
                items.append(_backup_pg_db(p, ctx, svc, name, db, env))
            except Exception as e:  # noqa: BLE001 - the others are dumped; the failure is raised below, by name
                failed[db] = p.redact(str(e) or type(e).__name__)[-300:]
    elif svc["kind"] == "mariadb":
        items, failed, more = mariadb.dump(sys.modules[__name__], p, ctx, name, svc, env)
        roles_snap, roles_fp = more["roles_snapshot"], more["roles_fingerprint"]
    elif svc["kind"] == "s3":
        items.append(objectstore.dump(sys.modules[__name__], p, name, svc, env))
    else:
        digest, size, out = _pipe(
            rdb_stream(svc["container"]),
            ["restic", "backup", "--stdin", "--stdin-filename", f"services/{name}/dump.rdb", "--tag", f"svc:{name}", "--json"],
            src_env={**os.environ, "REDISCLI_AUTH": _open(p, ctx, secret_dir(ctx) / name / "admin.age").strip()},
            dst_env=env, timeout=1800)
        keys = int((_vk(p, ctx, svc, "DBSIZE").strip() or "0"))
        items.append({"database": "dataset", "bytes": size, "snapshot": _snapshot_id(out), "keys": keys, "sha256": digest})
    res = {"ts": p.iso(), "ok": not failed, "seconds": round(time.time() - t0, 1), "items": items,
           **({"epoch": env["RESTIC_REPOSITORY"].rsplit("/", 1)[-1]} if env.get("RESTIC_EPOCH") == "monthly" else {}),
           "roles_snapshot": roles_snap if svc["kind"] not in ("valkey", "s3") else None,
           "roles_fingerprint": roles_fp if svc["kind"] in DATABASES else None, **({"databases_snapshot": made_snap} if made_snap else {}),
           **({"failed": failed} if failed else {}), **({"skipped": skipped} if skipped else {})}
    return res


def _backup(p, ctx, name: str, svc: dict, env: dict) -> dict:
    res = dump(p, ctx, name, svc, env)
    items, failed, skipped = res["items"], res.get("failed") or {}, res.get("skipped") or []
    size = sum(i["bytes"] for i in items)
    if not failed:
        svc["last_backup"] = {k: res[k] for k in ("ts", "ok", "seconds")} | {"databases": len(items), "bytes": size} | \
            ({"skipped": skipped} if skipped else {}) | ({"files_gone": g} if (g := ((items or [{}])[0].get("files") or {}).get("gone")) else {})
        svc.pop("backup_failed", None)
        save(p, ctx, svc)
    p.rotate_history(state_dir(ctx) / name / "backups.jsonl", max_bytes=4 * 1024 * 1024, keep_lines=500)
    p.append_jsonl(state_dir(ctx) / name / "backups.jsonl", res)
    if failed:
        raise ServiceError(f"{name}: {len(failed)} of {len(failed) + len(items)} databases not dumped: " +
                           "; ".join(f"{d}: {e}" for d, e in list(failed.items())[:3]))
    ctx.event("service.backup", service=name, databases=len(items), bytes=size, seconds=res["seconds"],
              **({"skipped": skipped} if skipped else {}))
    return res


def _backup_pg_db(p, ctx, svc: dict, name: str, db: str, env: dict) -> dict:
    """One database: export a snapshot in a read-only REPEATABLE READ transaction, stream pg_dump of exactly
    that snapshot into restic while the same transaction computes the content and schema fingerprint, as a role that may only
    read (pgrights). If the proof cannot be taken, the dump is still made (and the manifest says the proof is missing)."""
    import threading
    # not compressed here: restic compresses, and tonight's dump then shares most of its blocks with last night's
    plain = bool(resticcmd.export_dir(env))        # for whoever reads it without this platform
    base = ["docker", "exec", svc["container"], "pg_dump", "-U", "postgres", *(["-Fp"] if plain else ["-Fc", "-Z", "0"])]
    dump_cmd = list(base)
    dst = ["restic", "backup", "--stdin", "--stdin-filename", f"services/{name}/{_dump_file(db, plain)}", "--tag", f"svc:{name}", "--tag", f"db:{db}", "--json"]
    fp, fp_err, result, counts, at = None, None, {}, {}, p.iso()     # a change after `at` may not be in the dump
    try:
        with pgrights.reading(sys.modules[__name__], p, svc, db) as sess:
            snap_id = sess.at_once(FP_SET)
            if not re.fullmatch(r"[0-9A-F-]+", snap_id or ""):
                raise ServiceError(f"unexpected snapshot id {snap_id[:40]!r}")
            dump_cmd += [f"--snapshot={snap_id}"]

            def dump():
                try:
                    result["pipe"] = _pipe(dump_cmd + [db], dst, dst_env=env)
                except Exception as e:  # noqa: BLE001 - re-raised below in the caller's thread
                    result["error"] = e
            th = threading.Thread(target=dump, daemon=True)
            th.start()
            try:
                fp = fingerprint(sess.q)
            except Exception as e:
                fp_err = f"{type(e).__name__}: {str(e)[:200]}"
            th.join()
    except (ServiceError, p.PctlError) as e:
        fp_err = fp_err or f"snapshot session: {str(e)[:200]}"
    if "pipe" not in result:
        if "error" in result and not fp_err:
            raise result["error"]
        # no snapshot session, or a proof that failed and took its snapshot away before pg_dump had read it: a plain
        # dump, consistent in itself. If the database cannot be read at all, this one says why.
        result["pipe"] = _pipe(base + [db], dst, dst_env=env)
    digest, size, out = result["pipe"]
    snap = _snapshot_id(out)
    if fp:
        counts = {t: int(v.split(":")[0]) for t, v in fp["data"].items()}
    else:
        with contextlib.suppress(ServiceError, p.PctlError):      # no free connection, or a function only somebody else may call: the dump itself is whole
            counts = table_counts(p, svc, db)
    return {"database": db, "at": at, "bytes": size, "snapshot": snap, "tables": counts, "sha256": digest,
            "fingerprint": fp, "fingerprint_def": pg_fp_definition() if fp else None, "fingerprint_error": fp_err,
            "consistent": fp is not None, **({"format": "plain", "owners": _owners(p, svc, db)} if plain else {})}


def _owners(p, svc: dict, db: str) -> list[str]:
    """Who owns something in a database: an SQL script says so only among everything else (pgload.script)."""
    return json.loads(_exec(p, svc, "SELECT coalesce(json_agg(DISTINCT pg_get_userbyid(refobjid)), '[]') FROM pg_shdepend WHERE deptype = 'o' AND dbid = "
                                    "(SELECT oid FROM pg_database WHERE datname = current_database())", db=db))


def _dump_file(db: str, plain: bool) -> str:
    """`plain`: in an export the name is a file's, beside roles.sql and databases.sql, and a database may be called anything, "../x" as well."""
    if not plain:
        return f"{db}.dump"
    name = re.sub(r"[^\w.-]|^\.", lambda c: "".join(f"%{b:02X}" for b in c[0].encode()), db)
    return f"{name} (database).sql" if name in ("roles", "databases") else f"{name}.sql"


# what the platform's own pg_dump writes of a database besides what is in it, but its privileges: those stand behind everything else in a dump
DB_ACL = """SELECT string_agg(format(E'REVOKE ALL ON DATABASE %1$I FROM PUBLIC;\nREVOKE ALL ON DATABASE %1$I FROM %2$I;\n', d.datname, d.datdba::regrole::name)
 || (SELECT coalesce(string_agg(format('GRANT %s ON DATABASE %I TO %s%s;', a.privilege_type, d.datname,
 CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(a.grantee)) END, CASE WHEN a.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END),
 E'\n' ORDER BY a.grantee <> d.datdba, a.grantee, a.privilege_type), '') FROM aclexplode(d.datacl) a), E'\n' ORDER BY d.datname)
 FROM pg_database d WHERE d.datacl IS NOT NULL AND d.datname = ANY(string_to_array(:'dbs', E'\n'))"""


def _databases_sql(p, svc: dict, dbs: list[str]) -> str:
    """CREATE DATABASE for each, with its owner, encoding, settings and privileges: the plain dump of a database has none of that, so that it can be
    loaded into one of any name."""
    out = []
    for db in dbs:
        if db != "postgres":                       # every engine has its own
            out.append(p.run(["docker", "exec", svc["container"], "pg_dump", "-U", "postgres", "--create", "--schema-only", "--section=post-data", "-T", "*", db],
                             timeout=300).stdout)
    acl = p.run(["docker", "exec", "-i", svc["container"], "psql", "-X", "-q", "-A", "-t", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-v", "dbs=" + "\n".join(dbs)],
                input=DB_ACL + ";\n", timeout=300).stdout
    return "\n".join([*out, "\\connect postgres", acl, ""])


def backup_manifests(ctx, name: str) -> list[dict]:
    """The records of a service's complete backups, newest first (a run that could not dump every database is passed
    over: it proves nothing whole)."""
    f = state_dir(ctx) / name / "backups.jsonl"
    # only its end is read, through safefs (no link, no FIFO); a torn or foreign line is skipped
    try:
        lines = [b.decode("utf-8", "replace")             # root keeps 500 (never every line of 4 MiB)
                 for b in safefs.last_lines(safefs.read_tail(f, 4 * 1024 * 1024, {state_dir(ctx)}), 1000)]
    except FileNotFoundError:
        return []
    except OSError as e:
        raise ServiceError(f"{name}: its backup records cannot be read ({e.strerror or e})") from e
    out = []
    for line in reversed(lines):
        with contextlib.suppress(ValueError, RecursionError):
            rec = json.loads(line)
            if isinstance(rec, dict) and rec.get("ok") is not False:
                out.append(rec)
    return out


def last_backup_manifest(ctx, name: str) -> dict | None:
    """What the last complete backup of a service holds."""
    return next(iter(backup_manifests(ctx, name)), None)


def stored_in(p, ctx, man: dict) -> dict:
    """The environment for restic that opens the repository a backup was written to: with one repository a month
    (backup-restore.md) that is not always this month's. Until 0.25 a drill in the first hours of a month looked for last
    night's dumps in a repository that did not exist yet."""
    env = {**os.environ, **p.backup_env(ctx)}
    base, epoch = env.get("RESTIC_REPOSITORY_BASE"), str(man.get("epoch") or "epoch-" + str(man.get("ts") or "")[:7])
    if env.get("RESTIC_EPOCH") == "monthly" and base and re.fullmatch(r"epoch-[0-9]{4}-[0-9]{2}", epoch):
        env["RESTIC_REPOSITORY"] = f"{base.rstrip('/')}/{epoch}"
    return env


def close_own_databases(p, svc: dict) -> None:
    """An app's login may open its own database and none of the engine's. No dump holds this for both, so an
    engine that is filled from a backup is told first."""
    _exec(p, svc, "REVOKE CONNECT ON DATABASE postgres FROM PUBLIC; REVOKE CONNECT ON DATABASE template1 FROM PUBLIC;")


def load_pg(p, ctx, svc: dict, man: dict, tag: str, env: dict, host: str = "/var/run/postgresql") -> list[dict]:
    """Put a backup of a PostgreSQL service into the empty engine `tag` and compare what is there with what was recorded
    inside the backup's snapshot: one check for each database, then the cluster's roles. The drill and `service restore`
    are this same function, so the drill proves the way back that is really taken. `host`: where the app's own login
    is tried (the engine must ask for its password there)."""
    name, checks, fake = svc["name"], [], {"container": tag}
    close_own_databases(p, fake)
    roles = _restic(p, ctx, ["dump", man.get("roles_snapshot") or "latest", f"/services/{name}/roles.sql"], env=env).stdout
    p.run(["docker", "exec", "-i", tag, "psql", "-X", "-q", "-U", "postgres"], input=roles, check=False)
    if man.get("databases_snapshot"):
        made = _restic(p, ctx, ["dump", man["databases_snapshot"], f"/services/{name}/databases.sql"], env=env).stdout
        p.run(["docker", "exec", "-i", tag, "psql", "-X", "-q", "-U", "postgres"], input=made, check=False)
    # roles first: later recovery steps (a credential re-sync) must not influence this proof
    want_roles, roles_chk = man.get("roles_fingerprint"), None
    if want_roles and "error" not in want_roles:
        got_roles = json.loads(_exec(p, fake, FP_SET + FP_ROLES).strip().splitlines()[-1])
        bad = sorted(k for k in want_roles if want_roles[k] != got_roles.get(k))
        detail = {}
        if "roles" in bad:
            w, g = want_roles["roles"], got_roles.get("roles") or {}
            detail = {"missing_roles": sorted(set(w) - set(g))[:10],
                      "different_roles": sorted(r for r in w if r in g and w[r] != g[r])[:10]}
        roles_chk = {"check": "roles", "roles": len(want_roles.get("roles") or {}), "identical": not bad,
                     "different": bad, **detail, "ok": not bad}
    for it in man["items"]:
        try:
            checks.append(_load_pg_db(p, ctx, svc, it, tag, env, host))
        except Exception as e:  # noqa: BLE001 - one database that cannot be put back does not hide what the others hold
            checks.append({"database": it.get("database"), "error": f"{type(e).__name__}: {p.redact(str(e))[:300]}", "ok": False})
    if roles_chk:                               # proven before any recovery step, listed after the databases
        checks.append(roles_chk)
    return checks


def _load_pg_db(p, ctx, svc: dict, it: dict, tag: str, env: dict, host: str) -> dict:
    name, db, fake, plain = svc["name"], it["database"], {"container": tag}, it.get("format") == "plain"
    me, src, not_made = sys.modules[__name__], ["restic", "dump", it["snapshot"] or "latest", f"/services/{name}/{_dump_file(db, plain)}"], []
    if plain:
        digest, _n, not_made = pgload.script(me, p, fake, db, src, it.get("owners") or [], env)
    else:                                                        # the engine's own database is there already
        digest, _n = pgload.archive(me, p, fake, db, src, create=db != "postgres", src_env=env)
    if not it.get("unrecorded") and digest != it["sha256"]:      # what was restored is byte-for-byte what was backed up
        return {"database": db, "check": "dump integrity", "ok": False}
    if it.get("unrecorded") or it.get("fingerprint_error") and not it["tables"]:      # known by its snapshot alone (hostrestore._last_dumps): restic has compared its bytes
        got, good = table_counts(p, fake, db), True
        chk = {"database": db, "proof": "read", "tables": len(got), "rows_restored": sum(got.values())}
    elif it.get("fingerprint"):       # content, sequences and schema: exact, from the dump's own snapshot
        used = schemaproof.as_measured(it.get("fingerprint_def"), PG_PROOF_SECTIONS, PG_SCHEMA_SECTIONS)
        with pgrights.reading(me, p, fake, db) as sess:
            sess.at_once(FP_SET)
            got, behind = fingerprint(sess.q, used), sequences_behind(json.loads(sess.q(SEQ_AHEAD)))
        cmp = schemaproof.judge(apply_comparability(compare_fingerprints(it["fingerprint"], got),
                                                    comparable(it.get("fingerprint_def"), pg_fp_definition(used))), used, PG_PROOF_SECTIONS)
        cmp["sequences_safe"] = not behind
        cmp["sequences_behind"] = behind[:10]
        if not cmp["sequences_identical"] and not behind:
            cmp["sequences_note"] = "values moved while the backup ran (sequences are not transactional); all are ahead of their data"
        good = cmp["content_identical"] and cmp["sequences_safe"]
        chk = {"database": db, "proof": "content", **cmp,
               "rows_restored": sum(int(v.split(":")[0]) for v in (got.get("data") or {}).values())}
    else:                           # older backups: tables and row counts only
        got = table_counts(p, fake, db)
        missing = sorted(set(it["tables"]) - set(got))
        diff = {t: (it["tables"][t], got.get(t)) for t in it["tables"] if t in got and got[t] != it["tables"][t]}
        outside = {t: v for t, v in diff.items() if not counts_match(*v)}
        good = not missing and not outside
        chk = {"database": db, "proof": "counts", "tables": len(it["tables"]), "rows": sum(it["tables"].values()),
               "rows_restored": sum(got.values()), "exact": not diff, "missing": missing[:5],
               "mismatched": dict(list(outside.items())[:5]),
               "note": "backup taken before content proofs: only row counts can be compared"}
    if not_made:
        chk["given_to_the_owner"] = [p.redact(x) for x in not_made[:10]]
    app = _app_access(p, ctx, svc, tag, db, host)
    if app:
        chk["app"] = app
        good = good and app["ok"]
    return schemaproof.verdict(chk, good)


def load_valkey(p, svc: dict, man: dict, volume: str, tag: str, env: dict, args: tuple = ()) -> dict:
    """A backed-up Valkey dataset in `volume`, served by the isolated engine `tag` without its append-only file (an
    engine that finds none starts empty, whatever dump.rdb holds): the dump's bytes and its number of keys."""
    cat, it = CATALOG["valkey"], man["items"][0]
    run = ["docker", "run", "--label", "paas.step=true", "--network", "none", "--user", f"{cat['uid']}:{cat['uid']}", "--cap-drop", "ALL", "-v", f"{volume}:/data"]
    digest, _n, _ = _pipe(["restic", "dump", it["snapshot"] or "latest", f"/services/{svc['name']}/dump.rdb"],
                          [*run[:2], "--rm", "-i", *run[2:], "--entrypoint", "sh", svc["image"], "-c", "cat > /data/dump.rdb"],
                          src_env=env)
    making.named(p, [*run[:2], "-d", "--name", tag, *run[2:], "--label", "paas.drill=true", svc["image"], "valkey-server",
                    "--dir", "/data", "--appendonly", "no", "--port", "6379", *args])
    keys = None
    for _ in range(60):
        r = p.run(["docker", "exec", tag, "valkey-cli", "DBSIZE"], check=False)
        if r.returncode == 0 and r.stdout.strip().isdigit():
            keys = int(r.stdout.strip())
            break
        time.sleep(1)
    same = digest == it.get("sha256") if it.get("sha256") else None
    return {"database": "dataset", "keys_expected": it.get("keys"), "keys_restored": keys, "bytes_identical": same,
            "ok": keys is not None if it.get("unrecorded") else same is not False and counts_match(it.get("keys") or 0, keys)}


def drill(p, ctx, name: str, who: str = "cli", image: str | None = None) -> dict:
    """Restore the latest backup into an isolated, throw-away instance (no network, its own volume, same
    engine digest, or `image`: the one an update is about to move to) and prove it. PostgreSQL: the dump's bytes, then every table's content fingerprint, the
    schema (12 sections), sequences, the cluster's roles and the bound app's own login, table access and
    declared checks, all compared with what was recorded inside the backup's snapshot. Older manifests and
    Valkey: row/key counts only (and the result says so). The live service is never touched."""
    svc = load(ctx, name)
    man = last_backup_manifest(ctx, name)
    if not svc or not man:
        raise ServiceError(f"{name}: no backup to drill (run: pctl service backup {name})")
    cat, env = CATALOG[svc["kind"]], stored_in(p, ctx, man)
    svc = {**svc, "image": image or svc["image"]}          # in here only: the record is read again at the end
    tag = f"paas-drill-{name}-{secrets.token_hex(3)}"
    t0, checks, ok = time.time(), [], True
    _undo(p, ctx, "drill", name)
    making.begin(p, ctx, "drill", name, f"service-{name}", containers=[tag, f"{tag}-init"], volumes=[tag, f"{tag}-config", f"{tag}-restore"],
                 dirs=[f"{os.environ.get('PAAS_DRILL_TMP', '/var/tmp')}/{tag}-files-*"])
    try:
        p.run(["docker", "volume", "create", "--label", "paas.drill=true", tag])
        p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "-v", f"{tag}:/d",
               "--entrypoint", "chown", svc["image"], f"{cat['uid']}:{cat['uid']}", "/d"])
        if svc["kind"] == "supabase":
            import supabase as _sb
            item = man["items"][0]
            if item.get("format") != "supabase":
                raise ServiceError("the latest backup is not in the Supabase format")
            chk = _sb.drill(sys.modules[__name__], p, ctx, svc, item, tag, env)
            ok &= chk["ok"]
            checks.append(chk)
        elif svc["kind"] == "postgres":
            # same engine image, same initdb options as the service; the app roles must log in with passwords
            hba = "local all postgres trust\\nlocal all all scram-sha-256\\n"
            p.run(["docker", "run", "--rm", "--label", "paas.step=true", "-i", "--network", "none", "--user", f"{cat['uid']}:{cat['uid']}", "--cap-drop", "ALL",
                   "-v", f"{tag}:{cat['data']}", "--entrypoint", "sh", svc["image"], "-c",
                   "initdb -D /var/lib/postgresql/data -U postgres --auth-local=trust --no-locale -E UTF8 --data-checksums >/dev/null"
                   f" && printf '{hba}' > /var/lib/postgresql/data/pg_hba.conf"])
            making.named(p, ["docker", "run", "-d", "--name", tag, "--network", "none", "--user", f"{cat['uid']}:{cat['uid']}",
                            "--cap-drop", "ALL", "--memory", "512m", "--tmpfs", f"/var/run/postgresql:uid={cat['uid']},gid={cat['uid']}",
                            "--label", "paas.drill=true", "-v", f"{tag}:{cat['data']}", svc["image"], "postgres", "-c", "listen_addresses=",
                            "-c", "shared_preload_libraries=pg_stat_statements"])
            for _ in range(60):
                if p.run(["docker", "exec", tag, "pg_isready", "-q", "-U", "postgres", "-h", "/var/run/postgresql"], check=False).returncode == 0:
                    break
                time.sleep(1)
            checks = load_pg(p, ctx, svc, man, tag, env)
            ok = all(c["ok"] for c in checks)
        elif svc["kind"] == "mariadb":
            init_data(p, {**svc, "volume": tag}, _password())
            mem = max(512, mb(p, svc["memory"]) // 2)
            making.named(p, mariadb.isolated(svc, ["docker", "run", "-d", "--name", tag, "--network", "none", "--user", f"{cat['uid']}:{cat['uid']}", "--cap-drop", "ALL",
                                                  "--read-only", "--tmpfs", "/tmp", "--memory", f"{mem}m", "--label", "paas.drill=true"], tag, cat["uid"], mem))
            mariadb.ready(p, tag)
            checks = mariadb.load(sys.modules[__name__], p, ctx, svc, man, tag, env)
            ok = all(c["ok"] for c in checks)
        elif svc["kind"] == "s3":
            it = man["items"][0]
            objectstore.put_back(p, env, svc, it, tag, cat["uid"])
            checks.append(objectstore.prove(sys.modules[__name__], p, ctx, svc, it, tag, tag, [
                "docker", "run", "-d", "--name", tag, "--network", "none", "--user", f"{cat['uid']}:{cat['uid']}", "--cap-drop", "ALL", "--read-only",
                "--tmpfs", "/tmp", "--memory", "256m", "--label", "paas.drill=true"]))
            ok &= checks[-1]["ok"]
        else:
            checks.append(load_valkey(p, svc, man, tag, tag, env))
            ok &= checks[-1]["ok"]
    except Exception as e:  # a failed drill is a result, not a crash
        ok = False
        checks.append({"error": f"{type(e).__name__}: {str(e)[:200]}", "ok": False})
    finally:
        with contextlib.suppress(ServiceError):        # written down, and tried again at the next reconcile
            _undo(p, ctx, "drill", name)
    res = {"ts": p.iso(), "ok": bool(ok), "seconds": round(time.time() - t0, 1), "backup": man["ts"], "checks": checks}
    res["proved"] = proof_levels(res)
    svc = load(ctx, name)
    svc["last_drill"] = {k: res[k] for k in ("ts", "ok", "seconds", "backup", "proved")}
    save(p, ctx, svc)
    p.rotate_history(state_dir(ctx) / name / "drills.jsonl", max_bytes=4 * 1024 * 1024, keep_lines=500)
    p.append_jsonl(state_dir(ctx) / name / "drills.jsonl", res)
    ctx.event("service.drill", service=name, ok=res["ok"], seconds=res["seconds"], backup=man["ts"], proved=res["proved"],
              databases=len([c for c in checks if c.get("database")]), by=who)
    return res


DRILL_MEMORY = {"postgres": "512m", "mariadb": "512m", "valkey": "256m", "s3": "256m", "supabase": "1g"}


def drill_room(p, ctx, svc: dict) -> str | None:
    """Why a drill of this service should wait: the throw-away engine runs beside everything else, outside the
    memory budget. None: there is room."""
    import shutil
    need = max(p.parse_size(DRILL_MEMORY.get(svc["kind"], "512m")), p.parse_size(svc["memory"]) if svc["kind"] == "valkey" else 0)
    with contextlib.suppress(OSError, ValueError, StopIteration):
        free = next(int(ln.split()[1]) * 1024 for ln in safefs.read_text(Path("/proc/meminfo")).splitlines() if ln.startswith("MemAvailable"))
        if free < need * 5 // 4:
            return f"a drill needs {p.fmt_bytes(need * 5 // 4)} of free memory, {p.fmt_bytes(free)} are free"
    data = int((svc.get("last_backup") or {}).get("bytes") or 0) * (1 if svc["kind"] == "s3" else 3)          # a dump grows when it is loaded, files do not
    root = p.run(["docker", "info", "-f", "{{.DockerRootDir}}"], check=False).stdout.strip()
    if root.startswith("/") and Path(root).is_dir() and data > (free := shutil.disk_usage(root).free) * 0.8:
        return f"a drill needs about {p.fmt_bytes(data)} on the disk, {p.fmt_bytes(free)} are free"
    return None


def _app_access(p, ctx, svc: dict, tag: str, db: str, host: str = "/var/run/postgresql") -> dict | None:
    """The bound app's role logs in to the restored copy with its own sealed password (scram, like the app)
    and reads every table it is granted; then the app's declared restore checks run as that role."""
    if svc.get("kind") == "mariadb":
        return mariadb.access(sys.modules[__name__], p, ctx, svc, tag, db)
    info = (svc.get("databases") or {}).get(db) or {}
    role = info.get("role")
    cred = secret_dir(ctx) / svc["name"] / "roles" / f"{role}.age" if role else None
    if not role or not cred.exists():
        return None
    pw = _open(p, ctx, cred).strip()
    base = ["docker", "exec", "-i", "-e", "PGPASSWORD", tag, "psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1",
            "-h", host, "-U", role, "-d", db]
    env = _with(PGPASSWORD=pw)
    r = p.run(base, input=APP_ACCESS, check=False, timeout=600, env=env)
    resynced = False
    if r.returncode != 0 and "password authentication failed" in (r.stderr or ""):
        # the app's credential changed after this backup (a rotation): a real restore re-applies the current
        # sealed password (every deploy does, via ensure_binding). Do exactly that, then prove the login again.
        with contextlib.suppress(p.PctlError):
            _exec(p, {"container": tag}, f"ALTER ROLE {_q(role)} PASSWORD '{pw}';")
        resynced = True
        r = p.run(base, input=APP_ACCESS, check=False, timeout=600, env=env)
    if r.returncode != 0:
        return {"role": role, "ok": False, "login": False, "credentials_resynced": resynced, "error": (r.stderr or "").strip()[-200:]}
    acc = json.loads(r.stdout.strip().splitlines()[-1])
    res = {"role": role, "login": True, "credentials_resynced": resynced, "readable_tables": acc["readable"], "writable_tables": acc["writable"],
           "usable_sequences": acc["sequences"], "read_every_table": acc["read_all"] == acc["readable"], "checks": []}
    for sql in info.get("checks") or []:
        # read-only transaction: a declared check can observe the restored copy, never change it
        c = p.run(base, input=f"BEGIN READ ONLY;\nSELECT ({sql})::boolean;\nCOMMIT;", check=False, timeout=300, env=env)
        val = c.stdout.strip().splitlines()[-1] if c.returncode == 0 and c.stdout.strip() else None
        res["checks"].append({"sql": sql, "ok": val == "t", "result": val or (c.stderr or "").strip()[-160:]})
    if resynced:
        res["note"] = ("the app's password changed after this backup: the restored role needed the current sealed password "
                       "(a deploy re-applies it); without that step the app could not log in to the restored database")
    res["ok"] = res["read_every_table"] and all(c["ok"] for c in res["checks"])
    return res


def proof_levels(res: dict) -> list[str]:
    """What a drill actually proved, strongest evidence last (shown as the proof chain in Bridge)."""
    if not res.get("ok"):
        return []
    dbs = [c for c in res.get("checks", []) if c.get("database")]
    lv = ["restored", "bytes"]
    if dbs and all(c.get("format") == "s3" for c in dbs):
        lv += ["files" if all(c.get("proof") == "content" for c in dbs) else "counts"]       # each object with its type, tags and checksum
    elif dbs and all(c.get("proof") == "content" for c in dbs):
        lv += ["content", "schema", "sequences"]
    elif dbs and all(c.get("proof") == "counts" or c.get("database") == "dataset" for c in dbs):
        lv += ["counts"]
    if any(c.get("check") == "roles" and c.get("ok") for c in res.get("checks", [])) or (
            dbs and all(c.get("format") == "supabase" and (c.get("inventory") or {}).get("roles_equal") is True for c in dbs)):
        lv.append("roles")
    if dbs and all(c.get("format") == "supabase" and (c.get("inventory") or {}).get("counts_equal")
                   and (c.get("inventory") or {}).get("cron_jobs_equal") for c in dbs):
        lv.append("auth-users-and-jobs")      # Auth users, factors, identities and the pg_cron jobs came back
    vd = [((c.get("inventory") or {}).get("counts") or {}).get("vault_digest") for c in dbs]
    vn = [((c.get("inventory") or {}).get("counts") or {}).get("vault_secrets") or [0, 0] for c in dbs]
    if dbs and all(d and d[0] == d[1] for d in vd) and any(n[0] for n in vn):
        lv.append("vault")                    # every Vault secret decrypts to the same value under the new key
    fl = [c.get("files") for c in dbs]
    if dbs and all(x and x.get("complete") for x in fl) and any(x.get("objects") for x in fl):
        lv.append("files")                    # every Storage object's bytes and type came back from the files snapshot
    apps = [c["app"] for c in dbs if c.get("app")]
    if apps and all(a.get("login") and a.get("read_every_table") for a in apps):
        lv.append("app-login")
    if apps and any(a.get("checks") for a in apps) and all(all(x["ok"] for x in a.get("checks", [])) for a in apps):
        lv.append("app-checks")
    return lv


# --------------------------------------------------------------------------- health and insights

PG_HEALTH_SQL = r"""
SELECT json_build_object(
 'version', current_setting('server_version'),
 'uptime_s', extract(epoch FROM now() - pg_postmaster_start_time())::int,
 'connections', (SELECT json_build_object('used', count(*), 'max', current_setting('max_connections')::int,
     'active', count(*) FILTER (WHERE state = 'active'), 'idle_in_tx', count(*) FILTER (WHERE state LIKE 'idle in transaction%'))
     FROM pg_stat_activity WHERE backend_type = 'client backend'),
 'cache_hit', (SELECT CASE WHEN sum(blks_hit + blks_read) > 0 THEN sum(blks_hit)::float / sum(blks_hit + blks_read) END FROM pg_stat_database),
 'reads', (SELECT sum(blks_hit + blks_read) FROM pg_stat_database),
 'deadlocks', (SELECT sum(deadlocks) FROM pg_stat_database),
 'temp_bytes', (SELECT sum(temp_bytes) FROM pg_stat_database),
 'oldest_query_s', (SELECT coalesce(max(extract(epoch FROM now() - query_start)), 0)::int FROM pg_stat_activity
     WHERE state = 'active' AND backend_type = 'client backend' AND pid <> pg_backend_pid()),
 'databases', (SELECT json_agg(json_build_object('name', datname, 'bytes', pg_database_size(datname)) ORDER BY datname)
     FROM pg_database WHERE NOT datistemplate)
)
"""
PG_DB_SQL = r"""
SELECT json_build_object(
 'seq_heavy', (SELECT coalesce(json_agg(x), '[]') FROM (SELECT format('%I.%I', schemaname, relname) AS table, seq_scan,
     coalesce(idx_scan, 0) AS idx_scan, n_live_tup AS rows FROM pg_stat_user_tables
     WHERE n_live_tup > 10000 AND seq_scan > 10 * greatest(coalesce(idx_scan, 0), 1) ORDER BY seq_scan DESC LIMIT 5) x),
 'bloat', (SELECT coalesce(json_agg(x), '[]') FROM (SELECT format('%I.%I', schemaname, relname) AS table, n_dead_tup AS dead,
     n_live_tup AS live FROM pg_stat_user_tables WHERE n_dead_tup > 10000 AND n_dead_tup > 0.2 * (n_live_tup + 1)
     ORDER BY n_dead_tup DESC LIMIT 5) x),
 'unused_indexes', (SELECT coalesce(json_agg(x), '[]') FROM (SELECT format('%I.%I', s.schemaname, s.indexrelname) AS index,
     pg_size_pretty(pg_relation_size(s.indexrelid)) AS size FROM pg_stat_user_indexes s JOIN pg_index i ON i.indexrelid = s.indexrelid
     WHERE s.idx_scan = 0 AND NOT i.indisunique AND pg_relation_size(s.indexrelid) > 1048576 ORDER BY pg_relation_size(s.indexrelid) DESC LIMIT 5) x),
 'top_queries', (SELECT coalesce(json_agg(x), '[]') FROM (SELECT left(regexp_replace(query, '\s+', ' ', 'g'), 160) AS query, calls,
     round(mean_exec_time::numeric, 2) AS mean_ms, round(total_exec_time::numeric, 0) AS total_ms, rows
     FROM pg_stat_statements WHERE dbid = (SELECT oid FROM pg_database WHERE datname = current_database())
     AND query !~* '^(BEGIN|COMMIT|SET|SHOW)' ORDER BY total_exec_time DESC LIMIT 5) x)
)
"""

# the same without the query statistics: a database that never ran CREATE EXTENSION pg_stat_statements still reports
PG_DB_SQL_NO_TOP = PG_DB_SQL[:PG_DB_SQL.index(" 'top_queries'")] + " 'top_queries', '[]'::json)"


# of every database, asked in the engine's own: in an app's database the view of that name may be the app's
PG_TOP_SQL = "SELECT coalesce(json_object_agg(d.datname, q), '{}') FROM pg_database d, LATERAL (SELECT " + \
    PG_DB_SQL[PG_DB_SQL.index("(SELECT", PG_DB_SQL.index("'top_queries'")):PG_DB_SQL.rindex(")")].replace(
        "(SELECT oid FROM pg_database WHERE datname = current_database())", "d.oid").replace("FROM pg_stat_statements", "FROM {where}.pg_stat_statements") + ") t(q)"
PG_STATS_AT = "SELECT quote_ident(extnamespace::regnamespace::text) FROM pg_extension WHERE extname = 'pg_stat_statements'"


def _top_queries(p, svc: dict) -> dict | None:
    """{database: its slowest queries}; None: the engine does not count them."""
    try:
        if not (where := _exec(p, svc, PG_STATS_AT).strip()):
            _exec(p, svc, "CREATE EXTENSION IF NOT EXISTS pg_stat_statements WITH SCHEMA public;")
            where = "public"
        return json.loads(_exec(p, svc, PG_TOP_SQL.replace("{where}", where)))
    except p.PctlError:
        return None


def _each_database(p, svc: dict, names: list[str]) -> tuple[dict, list[str]]:
    """({database: what is worth a look in it}, those whose slowest queries nobody counts)."""
    plane, off = svc["kind"] == "supabase", []
    per = {d: json.loads(_exec(p, svc, PG_DB_SQL_NO_TOP, db=d)) for d in names if d in svc.get("databases", {}) or plane and d == "postgres"}
    top = _top_queries(p, svc) if per else {}                                    # a plane has one database, and its extension is there
    for d, v in per.items():
        if top is None:
            off.append(d)
        else:
            v["top_queries"] = top.get(d) or []
    return per, off


def health(p, ctx, name: str) -> dict:
    """Live snapshot + explained findings. One round trip per database; bounded time."""
    svc = load(ctx, name)
    if not svc:
        raise ServiceError(f"no service {name!r}")
    state = p.run(["docker", "inspect", "-f", "{{.State.Status}} {{.State.Health.Status}} {{.RestartCount}} {{.Id}}",
                   svc["container"]], check=False).stdout.split()
    out = {"service": name, "kind": svc["kind"], "version": svc["version"], "state": state[0] if state else "missing",
           "health": state[1] if len(state) > 1 else None, "restarts": int(state[2]) if len(state) > 2 else 0,
           "memory_limit": p.parse_size(svc["memory"]), "last_backup": svc.get("last_backup"),
           "backup_failed": svc.get("backup_failed"), "last_drill": svc.get("last_drill"),
           "bound_by": bound_apps(ctx, name, p), "findings": []}
    if svc.get("stopped") and out["state"] != "running":
        out.update(stopped=svc["stopped"], memory_used=None)
        out["findings"].append({"severity": "info", "title": f"{name} is stopped on purpose (since {svc['stopped'].get('ts')})",
                                "observations": [f"last backup: {(svc.get('last_backup') or {}).get('ts') or 'never'}",
                                                 f"its {svc['memory']} is not reserved while it is stopped"],
                                "why": "Its data, keys and backups are kept; nothing can use it until it is started.",
                                "action": f"pctl service start {name}"})
        return out
    # the cgroup's own counter: instant, where `docker stats --no-stream` waits about two seconds for a sample
    used = p.cgroup_memory(state[3]) if len(state) > 3 else None
    if used is None:
        with_mem = p.run(["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", svc["container"]], check=False).stdout.strip()
        out["memory_used"] = with_mem.split("/")[0].strip() if with_mem else None
    else:
        out["memory_used"] = f"{used / 2**20:.1f}MiB" if used < 2**30 else f"{used / 2**30:.2f}GiB"
    import svcrestore
    if out["health"] != "healthy" and (why := svcrestore.lost(p, svc)):
        out["findings"].append({"severity": "high", "title": why, "observations": [f"last backup: {(svc.get('last_backup') or {}).get('ts') or 'never'}"],
                                "why": "There is nothing to start. Bound apps cannot reach their data until it is " + ("put back." if not (
                                    away := lostdata.known(p, ctx)) else f"there again: {lostdata.said(away)}."),
                                "action": "pctl doctor" if away else f"pctl service restore {name}"})
        return out
    import planeparts
    import supabase as _sb
    if (missing := planeparts.missing_finding(_sb, p, ctx, svc)) or out["health"] != "healthy":
        said = engine_says(p, svc["container"])
        out["findings"].append(missing or {"severity": "high", "title": f"{name} is {out['state']}/{out['health']}",
                                "observations": [f"restarts: {out['restarts']}", *([f"it says: {said}"] if said else [])], "why": "Bound apps cannot reach their data.",
                                "action": f"journalctl CONTAINER_TAG=paas/svc/{name}; pctl service start {name}. If its data is damaged: "
                                          f"pctl service restore {name} (without --replace it tells what it can go back to: its last backup, or "
                                          "every write up to now with --to latest; what is there now is kept)"})
        return out
    try:
        if svc["kind"] == "supabase":
            comps = {}
            for c in svc.get("components") or []:
                st = p.run(["docker", "inspect", "-f", "{{.State.Status}} {{.RestartCount}}",
                            _sb.cname(svc, c)], check=False).stdout.split()
                comps[c] = {"state": st[0] if st else "missing",
                            "health": "healthy" if st and st[0] == "running" and _sb.component_ready(p, svc, c) else "unhealthy",
                            "restarts": int(st[-1]) if st and st[-1].isdigit() else 0, "version": _sb.COMPONENTS[c]["version"]}
                if comps[c]["health"] != "healthy":
                    out["findings"].append({"severity": "high", "title": f"{name}/{c} is {comps[c]['state']}/{comps[c]['health']}",
                                            "observations": [f"restarts: {comps[c]['restarts']}"],
                                            "why": "Bound apps cannot use Auth or the Data API through a stopped part.",
                                            "action": f"pctl service start {name}; journalctl CONTAINER_TAG=paas/svc/{name}/{c}"})
            out["components"] = comps
            out["api_url"] = _sb.api_url(svc)
            out["jobs"] = _sb.jobs_state(p, svc)          # held after an import until the cutover releases them
            if out["jobs"]["held"] and out["jobs"]["active_jobs"]:
                out["findings"].append({"severity": "info", "title": f"{out['jobs']['active_jobs']} scheduled job(s) held",
                                        "observations": ["cron.launch_active_jobs = off"],
                                        "why": "An imported copy must not run the jobs its source still runs.",
                                        "action": f"at the cutover: pctl service jobs {name} --resume"})
            out["bound_to"] = (svc.get("bound_to") or {}).get("scope")
            out["readers"] = svc.get("readers") or []
            out["findings"] += [f] if (f := planeparts.finding(svc)) else []
        if svc["kind"] in ("postgres", "supabase"):
            h = json.loads(_exec(p, svc, PG_HEALTH_SQL).strip())
            per, off = _each_database(p, svc, [d["name"] for d in h.get("databases") or []])
            out["findings"] += [{"severity": "low", "title": f"Query statistics are off in {d}",
                                 "observations": ["the pg_stat_statements extension is not installed in this database"],
                                 "why": "Without it the slowest queries cannot be named.",
                                 "action": f"CREATE EXTENSION pg_stat_statements; in {d} (as the service admin)"} for d in off]
            for k in ("seq_heavy", "bloat", "unused_indexes"):
                h[k] = [x for v in per.values() for x in v.get(k) or []]
            h["top_queries"] = {db: v.get("top_queries") or [] for db, v in per.items()}
            for db, v in per.items():          # the index each scanned table would need, from its own queries
                for t in v.get("seq_heavy") or []:
                    t["suggestion"] = index_suggestion(t["table"], v.get("top_queries") or [])
            out.update(h)
            out["findings"] += pg_findings(h)
        elif svc["kind"] == "mariadb":
            h = mariadb.measure_health(p, svc)
            out.update(h)
            out["findings"] += mariadb.findings(h)
        elif svc["kind"] == "s3":
            out.update(objectstore.health(sys.modules[__name__], p, ctx, svc))
        else:
            h = valkey_info(p, ctx, svc)
            out.update(h)
            out["findings"] += valkey_findings(h)
            if h.get("measured") is None:
                out["findings"].append({"severity": "low", "title": f"No recent reading of {name}'s memory and keys",
                                        "observations": ["root reads them every minute (pctl metrics collect)"],
                                        "why": "Bridge shows root's reading: it cannot open the service's admin password.",
                                        "action": "systemctl status paas-metrics.timer"})
    except Exception as e:  # health must explain, never crash the console
        out["findings"].append({"severity": "medium", "title": "Statistics unavailable", "observations": [str(e)[:160]],
                                "why": "The engine did not answer the statistics query.", "action": f"pctl service show {name}"})
    if (archive := archive_of(svc)) and archive.on(svc):
        st = archive.status(sys.modules[__name__], p, ctx, name)          # what it cannot read, it says
        out["pitr"] = {k: st.get(k) for k in ("window", "archiver", "keep_days", "unread")}
        out["findings"] += st["findings"]
    if not svc.get("last_backup"):
        out["findings"].append({"severity": "medium", "title": "Never backed up", "observations": ["no backup recorded"],
                                "why": "Until a backup exists the volume is the only copy.",
                                "action": f"pctl service backup {name} (the nightly job does it automatically)"})
    else:
        h_, err = svcrecord.dump_age_h(p, svc), (svc.get("backup_failed") or {}).get("error")
        if (h_ is not None and h_ > svcrecord.DUMP_STALE_H) or err:       # it stayed "backed up" for ever
            out["findings"].append({"severity": "high", "about": "backup",         # the doctor: backuprun.findings
                                    "title": "The last backup did not complete" if err else f"The last complete backup is {h_:.0f} h old",
                                    "observations": [f"last complete backup: {svc['last_backup'].get('ts')}",
                                                     *([f"the last try failed ({svc['backup_failed'].get('ts')}): {str(err)[:200]}"] if err else [])],
                                    "why": "What changed since then exists once, in this service's volume.",
                                    "action": f"pctl service backup {name}"})
    if svc.get("last_backup") and not (svc.get("last_drill") or {}).get("ok"):
        out["findings"].append({"severity": "low", "title": "Restore not proven yet", "observations": ["no successful drill"],
                                "why": "A backup that was never restored is a hope, not a plan.",
                                "action": f"pctl service drill {name}"})
    import formerdata
    out["findings"] += formerdata.findings(p, svc)
    return out
