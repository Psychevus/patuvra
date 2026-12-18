"""What a release's databases looked like while it ran, so that going back to it is a decision with the facts.

A rollback switches code, not data. If the newer release changed a database's schema (a migration at start-up, by
hand, by a job), the older code meets a schema it was never written for. Often that is fine (a column was added);
sometimes it is not (a column was renamed, dropped or retyped), and then the older code fails or, worse, writes
the wrong thing. The platform cannot know which; it can know whether anything changed, and what.

For every PostgreSQL database an environment is bound to (`[bindings]`, docs/services.md), a deploy records:
* the schema fingerprint: tables, columns, types, constraints, indexes, views, functions, triggers, types and
  extensions, each section as a count and a digest (the same queries the backup drills use, services.FP_SCHEMA);
* the migration ledgers it finds: Prisma, Django, Alembic, Rails and golang-migrate, Knex, Drizzle, Flyway,
  Sequelize, TypeORM and `pctl service migrate` (paas.migrations): how many entries and the last ones.

It reads only the catalog and the small ledger tables, never the rows (about 0.1 s for 80 tables and 300
migrations, tests/unit/test_datastate.py). A database that cannot be measured is recorded as unknown and never
stops a deploy.

Before a rollback, the database as it is now is compared with what the target release saw when it last ran:
* the same: the rollback goes ahead, and says so;
* changed: a rollback by hand needs an explicit "yes, the schema changed" (`--schema-changed-ok`, or the box in
  Bridge), and the watchdog does not roll back on its own but alerts: an outage is visible, data written by code
  that misreads its schema may not be;
* unknown (recorded before 0.17, or not measurable): the rollback goes ahead, by hand and by the watchdog, and
  says that it could not compare (docs/rollback.md, the table "Before a rollback").
A deploy that fails its health check after its containers changed the schema is reported too: the previous
release keeps serving, now on the changed schema.
"""
from __future__ import annotations

import hashlib
import json

# (name, table, SQL for its entries in the order they were applied). Each runs only when the table exists.
LEDGERS = (
    ("Prisma", "public._prisma_migrations",
     "SELECT migration_name FROM public._prisma_migrations WHERE finished_at IS NOT NULL AND rolled_back_at IS NULL "
     "ORDER BY finished_at, migration_name"),
    ("Django", "public.django_migrations", "SELECT app || '.' || name FROM public.django_migrations ORDER BY id"),
    ("Alembic", "public.alembic_version", "SELECT version_num FROM public.alembic_version ORDER BY 1"),
    ("Rails or golang-migrate", "public.schema_migrations", "SELECT version::text FROM public.schema_migrations ORDER BY 1"),
    ("Knex", "public.knex_migrations", "SELECT name FROM public.knex_migrations ORDER BY id"),
    ("Drizzle", "drizzle.__drizzle_migrations", "SELECT hash FROM drizzle.__drizzle_migrations ORDER BY id"),
    ("Flyway", "public.flyway_schema_history",
     "SELECT coalesce(version, '') || ' ' || script FROM public.flyway_schema_history WHERE success ORDER BY installed_rank"),
    ("Sequelize", 'public."SequelizeMeta"', 'SELECT name FROM public."SequelizeMeta" ORDER BY name'),
    ("TypeORM", "public.migrations", "SELECT name FROM public.migrations ORDER BY id"),
    ("pctl service migrate", "paas.migrations", "SELECT name FROM paas.migrations ORDER BY applied_at, name"),
)
TAIL = 20                      # ledger entries kept per release (the newest)
SECTION_NAMES = {"columns": "tables and columns", "constraints": "constraints", "indexes": "indexes",
                 "views": "views", "functions": "functions", "triggers": "triggers", "types": "types",
                 "extensions": "extensions", "policies": "row security policies", "row_security": "row security",
                 "privileges": "privileges", "database": "database settings"}


def _digest(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()[:16]


def measure_db(q, schema_sql: str) -> dict:
    """One database through q(sql) -> text: its schema sections and its migration ledgers."""
    sections = json.loads(q(schema_sql) or "{}")
    names = [t for _, t, _ in LEDGERS]
    found = set(filter(None, (q("SELECT string_agg(t, E'\\n') FROM unnest(ARRAY[" +
                                ", ".join("'" + t.replace("'", "''") + "'" for t in names) +
                                "]) AS t WHERE to_regclass(t) IS NOT NULL") or "").split("\n")))
    ledgers = {}
    for name, table, sql in LEDGERS:
        if table not in found:
            continue
        try:
            entries = [e for e in (q(sql) or "").split("\n") if e]
        except Exception:                          # a table of that name that is not this tool's ledger
            continue
        ledgers[name] = {"count": len(entries), "digest": _digest(entries), "tail": entries[-TAIL:]}
    return {"schema": _digest(sections), "sections": sections, "ledgers": ledgers}


def measure(p, ctx, spec: dict) -> dict | None:
    """{binding: state} for every PostgreSQL binding of a release; None when it has no binding at all. Never raises.

    A binding whose service cannot be found or read is recorded as unknown, never left out (Review #8 R8-5): 0.20
    skipped it, so a release whose only database service had been removed, renamed or refused looked like a release
    with no database, and a rollback onto it went ahead as "nothing to compare". A binding to a kind without a schema
    (Valkey) is recorded as such and not compared."""
    import services as svcs
    out = {}
    for name, b in sorted(((spec.get("meta") or {}).get("bindings") or {}).items()):
        b = b if isinstance(b, dict) else {}
        try:
            svc = svcs.load(ctx, b.get("service") or "")
            if not svc:
                out[name] = {"service": b.get("service"), "database": b.get("database"),
                             "unknown": f"service {b.get('service')!r} is not on this server"}
                continue
            if svc.get("kind") not in ("postgres", "supabase"):
                out[name] = {"service": svc["name"], "kind": svc.get("kind"), "schemaless": True}
                continue
            db = "postgres" if svc["kind"] == "supabase" else b["database"]
            q = lambda sql, _svc=svc, _db=db: svcs._exec(p, _svc, sql, db=_db, timeout=20).strip()
            out[name] = {"service": svc["name"], "database": db, **measure_db(q, svcs.FP_SCHEMA)}
        except Exception as e:                     # noqa: BLE001 - measuring never blocks a deploy
            out[name] = {"service": b.get("service"), "database": b.get("database"), "unknown": str(e)[:160]}
    return out or None


def recorded(history: list[dict], release: str) -> dict | None:
    """What the release saw the last time it was active (newest record that has a measurement)."""
    for r in reversed(history):
        if r.get("release") == release and r.get("result") == "active" and "data" in r:
            return r["data"]
    return None


def retreat_decision(check: dict, *, automatic: bool, accepted: bool = False,
                     recovery: str = "integrity") -> dict:
    """The one admission rule for putting older code back on a database (0.24, P0 deployment review). Every path that
    does it asks here: a rollback by hand or by the watchdog, a canary's retreat by the watchdog or a person.
    `check` is compare(what the older release saw, the database now).

    {"go": bool, "state", "why"}:
    * same / none: go.
    * changed: hold unless a person accepted it (--schema-changed-ok, Bridge's box). Never automatic: older code on a
      newer schema can fail or write wrong data, and only the app's authors know which.
    * unknown: a person goes ahead (they see that it could not be compared); the watchdog holds unless the environment
      chose recovery = "availability".
    0.23 applied this to rollbacks only; a canary's retreat (the watchdog's, and Bridge's) routed every request back to
    the previous release and removed the canary before it looked at the database at all."""
    state = (check or {}).get("state") or "unknown"
    if state in ("same", "none") or accepted:
        return {"go": True, "state": state, "why": None}
    if state == "changed":
        return {"go": False, "state": state, "why": "the database changed since the older release ran"}
    if automatic and recovery == "integrity":
        return {"go": False, "state": state, "why": "the database could not be compared with what the older release "
                                                     "ran on"}
    return {"go": True, "state": state, "why": None}


def compare(then: dict | None, now: dict | None) -> dict:
    """{'state': 'same' | 'changed' | 'unknown' | 'none', 'changes': [plain sentences]}."""
    def schema(d):
        return {k: v for k, v in (d or {}).items() if isinstance(v, dict) and not v.get("schemaless")}
    now_s, then_s = schema(now), schema(then)
    if not now_s and not then_s:
        return {"state": "none", "changes": []}           # no PostgreSQL binding then or now: nothing to compare
    if then is None:
        return {"state": "unknown", "changes": ["no schema was recorded when this release ran (before 0.17, or not measured)"]}
    changes, unknown = [], False
    for name in sorted(set(then_s) - set(now_s)):          # R8-5: a database it ran with that cannot be seen now
        was = then_s[name]
        unknown = True
        changes.append(f"{name} ({was.get('service')}/{was.get('database')}): it ran with this database, which cannot "
                       "be measured now (binding or service removed, renamed or unreadable)")
    for name, cur in now_s.items():
        old = then_s.get(name)
        where = f"{name} ({cur.get('service')}/{cur.get('database')})"
        if not old or "unknown" in old or "unknown" in cur:
            unknown = True
            changes.append(f"{where}: not measured " + ("then" if not old or "unknown" in old else
                                                        f"now ({cur['unknown']})"))
            continue
        if old["schema"] != cur["schema"]:
            diff = sorted(k for k in set(old.get("sections") or {}) | set(cur.get("sections") or {})
                          if (old.get("sections") or {}).get(k) != (cur.get("sections") or {}).get(k))
            changes.append(f"{where}: schema changed ({', '.join(SECTION_NAMES.get(k, k) for k in diff) or 'details'})")
        for tool, led in (cur.get("ledgers") or {}).items():
            was = (old.get("ledgers") or {}).get(tool)
            if was and was["digest"] == led["digest"]:
                continue
            if not was:
                changes.append(f"{where}: {tool} migrations started ({led['count']} applied)")
                continue
            new = [e for e in led["tail"] if e not in set(was["tail"])]
            if led["count"] < was["count"]:
                what = f"went back from {was['count']} to {led['count']}"
            elif led["count"] == was["count"]:
                # same number of entries, different ledger: an entry was edited, replaced or rolled back and re-run
                what = "rewritten since" + (f" ({', '.join(new[-5:])})" if new else "")
            else:
                what = f"applied since: {', '.join(new[-5:]) or led['count'] - was['count']}"
            changes.append(f"{where}: {tool} migrations {what}")
        for tool, was in (old.get("ledgers") or {}).items():
            if tool not in (cur.get("ledgers") or {}):
                changes.append(f"{where}: the {tool} migration ledger is gone (it had {was['count']} entries)")
    if unknown and not any("schema changed" in c or "migrations" in c for c in changes):
        return {"state": "unknown", "changes": changes}
    return {"state": "changed" if changes else "same", "changes": changes}
