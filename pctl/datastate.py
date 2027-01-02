"""What a release's databases looked like while it ran, so that going back to it is a decision with the facts.

A rollback switches code, not data. If the newer release changed a database's schema (a migration at start-up, by
hand, by a job), the older code meets a schema it was never written for. Often that is fine (a column was added);
sometimes it is not (a column was renamed, dropped or retyped), and then the older code fails or, worse, writes
the wrong thing. The platform cannot know which; it can know whether anything changed, and what.

For every PostgreSQL or MariaDB database an environment is bound to (`[bindings]`, docs/services.md), a deploy records:
* the schema fingerprint: tables, columns, types, constraints, indexes, views, functions, triggers, types and
  extensions, each section as a count and a digest (the same queries the backup drills use, services.FP_SCHEMA);
* which database it is (its cluster and its number there): one that was put back from a backup since is a copy, and
  PostgreSQL writes some expressions in another way in a copy, so there they are compared as the drills do (0.27);
* the migration ledgers it finds: Prisma, Django, Alembic, Rails and golang-migrate, Knex, Drizzle, Flyway,
  Sequelize, TypeORM, Laravel and `pctl service migrate` (paas.migrations): how many entries and the last ones.

It reads only the catalog and the small ledger tables, never the rows (about 0.1 s for 80 tables and 300
migrations, tests/unit/test_datastate.py). A database that cannot be measured is recorded as unknown and never
stops a deploy.

Before a rollback, the database as it is now is compared with what the target release saw when it last ran:
* the same: the rollback goes ahead, and says so;
* changed: a rollback by hand needs an explicit "yes, the schema changed" (`--schema-changed-ok`, or the box in
  Bridge), and the watchdog does not roll back on its own but alerts: an outage is visible, data written by code
  that misreads its schema may not be;
* unknown: nothing was recorded (before 0.17), a database it ran on cannot be measured now, or the app keeps its data
  where the platform cannot look: a volume (SQLite, uploads), or a database outside this server (0.26, with_unseen).
  The watchdog holds and calls a person; a person goes ahead and is told what was not compared, and has to say so
  explicitly when the older release's own database cannot be read (docs/rollback.md, the table "Before a rollback").
A deploy that fails its health check after its containers changed the schema is reported too: the previous
release keeps serving, now on the changed schema.
"""
from __future__ import annotations

import hashlib
import json
from words import a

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
# the same tools on MariaDB, which has no schemas inside a database; Laravel's table has TypeORM's name and other columns
LEDGERS_MARIADB = (
    ("Prisma", "_prisma_migrations", "SELECT migration_name FROM _prisma_migrations WHERE finished_at IS NOT NULL AND rolled_back_at IS NULL ORDER BY finished_at, migration_name"),
    ("Laravel", "migrations", "SELECT migration FROM migrations ORDER BY id"),
    ("Django", "django_migrations", "SELECT CONCAT(app, '.', name) FROM django_migrations ORDER BY id"),
    ("Alembic", "alembic_version", "SELECT version_num FROM alembic_version ORDER BY 1"),
    ("Rails or golang-migrate", "schema_migrations", "SELECT version FROM schema_migrations ORDER BY 1"),
    ("Knex", "knex_migrations", "SELECT name FROM knex_migrations ORDER BY id"),
    ("Drizzle", "__drizzle_migrations", "SELECT hash FROM __drizzle_migrations ORDER BY id"),
    ("Flyway", "flyway_schema_history", "SELECT CONCAT(COALESCE(version, ''), ' ', script) FROM flyway_schema_history WHERE success ORDER BY installed_rank"),
    ("Sequelize", "SequelizeMeta", "SELECT name FROM SequelizeMeta ORDER BY name"),
    ("TypeORM", "migrations", "SELECT name FROM migrations ORDER BY id"),
)
TAIL = 20                      # ledger entries kept per release (the newest)
SECTION_NAMES = {"columns": "tables and columns", "constraints": "constraints", "indexes": "indexes",
                 "views": "views", "functions": "functions", "triggers": "triggers", "types": "types",
                 "extensions": "extensions", "policies": "row security policies", "row_security": "row security",
                 "privileges": "privileges", "database": "database settings"}


def _digest(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()[:16]


ITEMS_MAX = 2000              # item digests kept per database (8 hex characters each, about 22 KB in the history at
#                               most); more: not kept, "not known"


def measure_db(q, schema_sql: str, items_sql: str | None = None) -> dict:
    """One database through q(sql) -> text: its schema sections, their items as short digests (0.25; for at most
    ITEMS_MAX items) and its migration ledgers."""
    sections = json.loads(q(schema_sql) or "{}")
    if items_sql is None:
        import services
        items_sql = services.FP_ITEMS
    items = None
    try:
        got = json.loads(q(items_sql) or "{}")
        if isinstance(got, dict) and sum(len(v) for v in got.values() if isinstance(v, list)) <= ITEMS_MAX:
            items = got
    except Exception:                              # noqa: BLE001 - items are a refinement: without them, "not known"
        items = None
    names = [t for _, t, _ in LEDGERS]
    found = set(filter(None, (q("SELECT string_agg(t, E'\\n') FROM unnest(ARRAY[" +
                                ", ".join("'" + t.replace("'", "''") + "'" for t in names) +
                                "]) AS t WHERE to_regclass(t) IS NOT NULL") or "").split("\n")))
    copy = {}
    try:
        import services
        got = json.loads(q(services.FP_COPY) or "{}")
        copy = {k: got[k] for k in ("id", "alike") if got.get(k)}
    except Exception:                              # noqa: BLE001 - without it a restored copy is compared by its text, as up to 0.26
        copy = {}
    return {"schema": _digest(sections), "sections": sections, "ledgers": _ledgers(q, LEDGERS, found),
            **({"items": items} if items is not None else {}), **copy}


def measure_pg(p, svc: dict, db: str) -> dict:
    """The same, asked by a role that may read the database and nothing else: any table named above may be a view the app wrote."""
    import pgrights
    import services as svcs
    if svc.get("kind") == "supabase":              # an engine of its own: one app's, whose administrator asks
        return measure_db(lambda sql: svcs._exec(p, svc, sql, db=db, timeout=20).strip(), svcs.FP_SCHEMA)
    with pgrights.reading(svcs, p, svc, db, tries=3) as r:
        return measure_db(lambda sql: "\n".join(r.q(sql, many=True, timeout=20)), svcs.FP_SCHEMA)


def _ledgers(q, known: tuple, found: set[str]) -> dict:
    out = {}
    for name, table, sql in known:
        if table not in found:
            continue
        try:
            entries = [e for e in (q(sql) or "").split("\n") if e]
        except Exception:                          # a table of that name that is not this tool's ledger
            continue
        out[name] = {"count": len(entries), "digest": _digest(entries), "tail": entries[-TAIL:]}
    return out


def measure_mariadb(p, svc: dict, db: str) -> dict:
    """The same of a MariaDB database. One that was put back from a backup says all this in the same words, so nothing here asks which copy it is."""
    import mariadb
    names = ", ".join(mariadb.lit(t) for t in sorted({t for _, t, _ in LEDGERS_MARIADB}))
    with mariadb.momentary(p, svc["container"], db) as r:
        sections, items = mariadb.shape(r, db)
        found = {x[0] for x in r.rows(f"SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = {mariadb.lit(db)} AND TABLE_NAME IN ({names});", timeout=20)}
        ledgers = _ledgers(lambda text: "\n".join("\t".join(x) for x in r.rows(text + ";", db, timeout=20)), LEDGERS_MARIADB, found)
    whole = sum(map(len, items.values())) <= ITEMS_MAX
    return {"schema": _digest(sections), "sections": sections, "ledgers": ledgers,
            **({"items": {k: sorted(v.values()) for k, v in items.items()}} if whole else {})}


def measure(p, ctx, spec: dict) -> dict | None:
    """{binding: state} for every PostgreSQL and MariaDB binding of a release; None when it has no binding at all. Never raises.

    A binding whose service cannot be found or read is recorded as unknown, never left out: 0.20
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
            if svc.get("kind") == "mariadb":
                out[name] = {"service": svc["name"], "database": b["database"], **measure_mariadb(p, svc, b["database"])}
                continue
            if svc.get("kind") not in ("postgres", "supabase"):
                out[name] = {"service": svc["name"], "kind": svc.get("kind"), "schemaless": True}
                continue
            db = "postgres" if svc["kind"] == "supabase" else b["database"]
            out[name] = {"service": svc["name"], "database": db, **measure_pg(p, svc, db)}
        except Exception as e:                     # noqa: BLE001 - measuring never blocks a deploy
            out[name] = {"service": b.get("service"), "database": b.get("database"), "unknown": str(e)[:160]}
    return out or None


DATA_KEPT = 8                 # releases per environment whose measurement root keeps in its own copy
MISMATCH = "__mismatch__"


def _copy_path(ctx, app: str, env: str):
    import jobs
    return jobs.mirror_dir(ctx) / app / f"{env}.data.json"


def note(p, ctx, app: str, env: str, release: str, data) -> None:
    """A release went live on `data` (pctl.record): root keeps its own copy, beside the release-command ledger's
    mirror, outside every tree the broker writes (0.25, section 8 of the review's directive: "broker-writable status
    representations"). The history in the state tree is the broker's to write: a broker taken over could make a
    release's recorded database look like today's, and the watchdog would then go back across a migration. Never
    fails the deploy that calls it; outside root (the broker) there is nothing to keep."""
    import os
    if os.geteuid() != 0 or p.in_broker():
        return
    try:
        import jobs
        jobs._own_dir(jobs.mirror_dir(ctx))
        jobs._own_dir(jobs.mirror_dir(ctx) / app)
        path = _copy_path(ctx, app, env)
        cur = (p.read_json(path, {}) or {}).get("runs")
        runs = [r for r in (cur if isinstance(cur, list) else []) if isinstance(r, dict) and r.get("release") != release]
        cur = {"runs": [{"release": release, "ts": p.iso(), "data": data}, *runs][:DATA_KEPT]}
        p.write_atomic(path, json.dumps(cur, sort_keys=True), mode=0o600)
    except Exception as e:  # noqa: BLE001
        p.log("warn", "root's copy of a release's database measurement was not written", app=app, env=env,
              error=str(e)[:160])


def _with_names_taken_out(hist, mine) -> bool:
    """Whether the history says what root's copy says, but for text that up to 0.27 was taken out of it on the way (redaction.names). What counts is root's copy."""
    if isinstance(hist, dict) and isinstance(mine, dict):
        return hist.keys() == mine.keys() and all(_with_names_taken_out(v, mine[k]) for k, v in hist.items())
    if isinstance(hist, str) and isinstance(mine, str) and "[REDACTED]" in hist:
        first, *rest = hist.split("[REDACTED]")
        return mine.startswith(first) and mine[len(first):].endswith(rest[-1])
    return hist == mine


def recorded_for(p, ctx, app: str, env: str, release: str) -> dict | None:
    """What the release saw the last time it went live: root's own copy when it has one (and the history's must agree
    with it), else the history's (a release that went live before 0.25, or a reader that is not root). A history that
    disagrees with root's copy is reported as {MISMATCH: ...}, which compare() reads as "could not compare"."""
    import safefs
    hist = recorded(ctx.history(app, env), release)
    try:
        runs = (safefs.record(_copy_path(ctx, app, env)) or {}).get("runs", [])
    except safefs.Damaged:
        runs = None
    except OSError:                    # the broker, who may not read it: the history alone, as before 0.25
        runs = []
    if not isinstance(runs, list):     # that was taken for "root has no copy", and the history's word for enough
        return {MISMATCH: f"root's own record of what {release[:12]} ran on cannot be read; the next deploy writes it again"}
    mine = next((r for r in runs if isinstance(r, dict) and r.get("release") == release), None)
    if mine is None:
        return hist
    if hist is not None and _digest(hist) != _digest(mine.get("data")) and not _with_names_taken_out(hist, mine.get("data")):
        return {MISMATCH: f"the release history's record of what {release[:12]} ran on differs from root's own copy "
                          "(someone changed the history)"}
    return mine.get("data")


def recorded(history: list[dict], release: str) -> dict | None:
    """What the release saw the last time it was active (newest record that has a measurement)."""
    for r in reversed(history):
        if r.get("release") == release and r.get("result") == "active" and "data" in r:
            return r["data"]
    return None


# ------------------------------------------------------------------------------------- migration declarations
# What a release's authors say its migration does (paas.toml [migration] kind, docs/rollback.md "Migration
# declarations"). A declaration is a claim the platform cannot prove; it can contradict one. It never makes an
# automatic step less careful than an undeclared release, except "expand" with recovery = "availability".
KINDS = {
    "none": "no schema or data change",
    "expand": "backward-compatible expansion: the previous release still works on the new schema",
    "forward": "forward-compatible: this release works on the old schema, and its migration may run later",
    "destructive": "destructive: removes or rewrites what the previous release reads",
    "irreversible": "irreversible: what it changes cannot be put back without a restore",
    "unknown": "compatibility not known",
}
HARD = ("destructive", "irreversible")
MIGRATION_KEYS = {"kind", "note"}


def check_declaration(paas: dict) -> tuple[dict | None, list[str]]:
    """paas.toml [migration] -> ({"kind", "note"?}, violations). None when not declared (release ids unchanged)."""
    raw = paas.get("migration")
    if raw is None:
        return None, []
    if not isinstance(raw, dict):
        return None, ['migration: a [migration] table with kind = "none" | "expand" | ...']
    extra = sorted(set(raw) - MIGRATION_KEYS)
    if extra:
        return None, [f"migration: keys not allowed: {extra}"]
    kind = raw.get("kind")
    if kind not in KINDS:
        return None, [f"migration: kind must be one of {', '.join(KINDS)}"]
    note = raw.get("note")
    if note is not None and (not isinstance(note, str) or not 0 < len(note) <= 200 or
                             any(ord(c) < 32 for c in note)):
        return None, ["migration: note is one line of at most 200 characters"]
    return {"kind": kind, **({"note": note} if note else {})}, []


def declared(spec: dict | None) -> str:
    """A release's declared kind; "unknown" when it declared none or its spec cannot be read."""
    d = ((spec or {}).get("meta") or {}).get("migration")
    return d["kind"] if isinstance(d, dict) and d.get("kind") in KINDS else "unknown"


def strongest(kinds) -> str:
    """The kinds of every release being left, as one: a hard kind wins, then unknown or forward; "expand" only when
    each is expand or none; "none" only when each is none."""
    kinds = list(kinds) or ["unknown"]
    for k in ("irreversible", "destructive"):
        if k in kinds:
            return k
    if any(k not in ("none", "expand") for k in kinds):
        return "unknown" if "unknown" in kinds or any(k not in KINDS for k in kinds) else "forward"
    return "expand" if "expand" in kinds else "none"


def is_copy(old: dict, cur: dict) -> bool:
    """The database that was measured then is gone and this one is in its place: it was put back from a backup or a point in time."""
    return bool(old.get("id") and cur.get("id") and old["id"] != cur["id"])


def section_same(old: dict, cur: dict, section: str) -> bool:
    """Is a section of the schema what it was? In one and the same database by its text; in a copy of it also by the text without the
    casts and parentheses that a dump and a restore change (schemaproof): CHECK (status IN (...)) on a varchar column, for one."""
    a, b = (d.get("sections") or {} for d in (old, cur))
    if a.get(section) == b.get(section):
        return True
    a, b = (d.get("alike") or {} for d in (old, cur))
    return is_copy(old, cur) and a.get(section) is not None and a.get(section) == b.get(section)


def expand_consistent(then: dict | None, now: dict | None) -> tuple[bool, list[str]]:
    """Does what changed look like an expansion? Every schema item the older release ran with is still there,
    unchanged (a column with its type, default and NOT NULL; a constraint, an index, a view, a function, a grant...),
    and no migration ledger went back, was rewritten or disappeared. Items are compared by short digest (measure_db),
    so a rename, a type change or a dropped column is seen even when an addition keeps a section's count. A
    measurement without items (before 0.25, or more than ITEMS_MAX) is "not known", never "consistent".

    Still a necessary condition only: data rewritten in place (an UPDATE) changes no item, so a "yes" here never
    proves the declaration, while a "no" disproves it."""
    why = []
    def schema(d):
        return {k: v for k, v in (d or {}).items() if isinstance(v, dict) and not v.get("schemaless")}
    then_s, now_s = schema(then), schema(now)
    if not then_s:
        return False, ["nothing was recorded when the older release ran"]
    for name, old in then_s.items():
        cur = now_s.get(name)
        if not cur or "unknown" in old or "unknown" in cur:
            why.append(f"{name}: not measured")
            continue
        oi, ci = old.get("items"), cur.get("items")
        if not isinstance(oi, dict) or not isinstance(ci, dict):
            why.append(f"{name}: its schema items were not recorded (before 0.25, or too many): an expansion cannot be "
                       "told from a removal")
        else:
            for sec, vals in sorted(oi.items()):
                gone = set(vals or []) - set(ci.get(sec) or [])
                if gone and is_copy(old, cur) and sec in (old.get("alike") or {}):
                    if not section_same(old, cur, sec):
                        why.append(f"{name}: its database was put back from a backup since, so an expansion cannot be told from a removal "
                                   f"in its {SECTION_NAMES.get(sec, sec)}")
                elif gone:
                    why.append(f"{name}: {len(gone)} of the {SECTION_NAMES.get(sec, sec)} the older release ran with "
                               "are gone or changed")
        for tool, was in (old.get("ledgers") or {}).items():
            led = (cur.get("ledgers") or {}).get(tool)
            if not led:
                why.append(f"{name}: the {tool} ledger is gone")
                continue
            grew = int(led.get("count", 0)) - int(was.get("count", 0))
            wt, lt = list(was.get("tail") or []), list(led.get("tail") or [])
            keep = min(len(wt), TAIL - grew) if grew >= 0 else 0
            if grew < 0:
                why.append(f"{name}: {tool} migrations went back")
            elif grew == 0 and led.get("digest") != was.get("digest"):
                why.append(f"{name}: {tool} migrations were rewritten")
            elif grew > 0 and (keep <= 0 or wt[len(wt) - keep:] != lt[:keep]):
                why.append(f"{name}: {tool} migrations were rewritten" if keep > 0 else
                           f"{name}: {tool}: more migrations since than are kept to compare")
    return not why, why


def retreat_decision(check: dict, *, automatic: bool, accepted: bool = False,
                     recovery: str = "integrity", kind: str = "unknown", consistent: bool | None = None) -> dict:
    """The one admission rule for putting older code back on a database (0.24, P0 deployment review). Every path that
    does it asks here: a rollback by hand or by the watchdog, a canary's retreat by the watchdog or a person.
    `check` is compare(what the older release saw, the database now).

    {"go": bool, "state", "why"}:
    * same / none: go.
    * changed: hold unless a person accepted it (--schema-changed-ok, Bridge's box). Never automatic: older code on a
      newer schema can fail or write wrong data, and only the app's authors know which.
    * unknown: a person goes ahead (they see that it could not be compared), except when the older release had a database
      that cannot be read now ("unreadable", 0.26: docs/rollback.md promised that refusal, the code did not make it);
      the watchdog holds unless the environment chose recovery = "availability".
    0.23 applied this to rollbacks only; a canary's retreat (the watchdog's, and Bridge's) routed every request back to
    the previous release and removed the canary before it looked at the database at all.

    0.25 (the review's directive, section 5): `kind` is what the releases being left declared (strongest()), and
    `consistent` whether what changed looks like an expansion (expand_consistent()).
    * destructive / irreversible: a person decides, whatever the fingerprint says: an unchanged schema does not show
      that data the newer release rewrote can be read by the older one.
    * changed and declared "none": the declaration is contradicted; held as any change is.
    * changed, declared "expand" and consistent with it: a person may go back without --schema-changed-ok (told what
      was and was not checked); the watchdog only where the environment chose recovery = "availability".

    0.26: "unseen" (with_unseen: data in a volume or a database outside this server) is an unknown that nothing can
    contradict, so here the authors' word is all there is: when every release being left declared kind = "none", the
    watchdog goes back."""
    state = (check or {}).get("state") or "unknown"
    consistent = bool((check or {}).get("expand_ok")) if consistent is None else consistent
    out = {"state": state, "kind": kind, "why": None, "note": None}
    if accepted:
        if kind == "irreversible":
            out["note"] = "the newer release declared an irreversible migration: older code may need a restore"
        return {**out, "go": True}
    if kind in HARD:
        return {**out, "go": False, "why": f"a release that ran since then declared {a(kind)} migration: going back to older "
                                            "code needs a person, whatever the schema fingerprint shows"}
    if state in ("same", "none"):
        return {**out, "go": True}
    if state == "changed":
        if ((check or {}).get("epoch") or {}).get("ok") is False:
            return {**out, "go": False, "why": "the older release does not read the data as it is now"}
        if (check or {}).get("rehearsed"):
            return {**out, "go": False, "why": "going back was tried on a copy of the data, and the older release did not work as before"}
        if kind == "none":
            return {**out, "go": False, "why": "the database changed since the older release ran, although the "
                                                "newer release declared no schema change"}
        if kind == "expand" and consistent:
            note = ("the newer release declared a backward-compatible expansion, and every schema item the older "
                    "release ran with is still there (data rewritten in place is not visible to this check)")
            if not automatic or recovery == "availability":
                return {**out, "go": True, "note": note}
            return {**out, "go": False, "note": note,
                    "why": "the database changed since the older release ran (declared an expansion; the watchdog "
                           "goes back on a declaration only with recovery = \"availability\")"}
        return {**out, "go": False, "why": "the database changed since the older release ran"}
    unseen = bool((check or {}).get("unseen"))
    if unseen and kind == "none":
        return {**out, "go": True, "note": "this app's data was not compared; every release being left declared that it "
                                           "changes none ([migration] kind = \"none\")"}
    if automatic and recovery == "integrity":
        return {**out, "go": False, "why": "this app keeps data where the platform cannot compare it" if unseen else
                "the database could not be compared with what the older release ran on"}
    if not automatic and (check or {}).get("unreadable"):
        return {**out, "go": False, "why": "a database the older release ran on cannot be read now"}
    return {**out, "go": True, **({"note": "not compared: " + "; ".join((check or {}).get("changes") or [])[:400]}
                                  if unseen else {})}


def unseen_data(target: dict | None, left: list, volumes: bool = True) -> list[str]:
    """Where a release or one of the releases being left keeps data that no measurement covers, in words: volumes and
    host directories a service can write to, and a release command (`prisma migrate deploy` against a database that is
    not a binding). Up to 0.25 an app without a PostgreSQL binding counted as an app without data: the watchdog put v1
    back on an SQLite file v2 had rewritten from euros to cents, and v1 served 2500 for 25."""
    vols, step = set(), None
    for spec in (target, *left):
        spec = spec or {}
        for svc in ((spec.get("compose") or {}).get("services") or {}).values() if volumes else ():
            for m in (svc or {}).get("volumes") or []:
                if isinstance(m, dict) and m.get("type") == "volume" and not m.get("read_only") and m.get("source"):
                    vols.add(f"volume {m['source']}")
        for m in ((spec.get("meta") or {}).get("host_dirs") or []) if volumes else ():
            if isinstance(m, dict) and not m.get("read_only"):
                vols.add(f"host directory {m.get('source')}")
    for spec in left:
        if ((spec or {}).get("meta") or {}).get("release_step"):
            step = step or str(spec.get("release") or "")[:12]
    out = [f"it keeps data in {', '.join(sorted(vols)[:4])}{' and more' if len(vols) > 4 else ''}, which the platform does "
           "not read"] if vols else []
    if step:
        out.append(f"release {step} ran a release command, and the app has no database binding that shows what it changed")
    if any(s is None for s in left):
        out.append("what a release in between used is not known: its stored specification is missing or refused")
    return out


def with_unseen(check: dict, target: dict | None, left: list, volumes: bool = True) -> dict:
    """compare() for the whole app: "none" only when there is nothing the platform fails to see. "This app has no data"
    and "I cannot see this app's data" were one word until 0.26. A measured database decides for the app as before."""
    if check.get("state") != "none":
        return check
    why = unseen_data(target, left, volumes)
    return {"state": "unknown", "changes": why, "unseen": True} if why else check


def said(check: dict) -> str:
    """What foreseen() found, in one line, for `pctl rollback --dry-run`."""
    ep, needs = check.get("epoch") or {}, " (a rollback needs --schema-changed-ok)"
    if check.get("kind") in HARD:
        return f"data: {check['why']}{needs}"
    if check.get("rehearsed"):
        return f"data: {check['changes'][0]}{needs}"
    if ep and not (ep["ok"] and check.get("state") == "changed"):
        return f"data: {ep['said']}" + ("" if ep["ok"] else needs)
    if check.get("state") == "changed" and not check.get("why", True):
        return "databases: changed since that release ran, by an expansion as the releases since then declared: every item it ran with is still there"
    return {"same": "databases: unchanged since that release ran", "changed": f"databases: CHANGED since that release ran{needs}",
            "none": ""}.get(check.get("state"),
                            "data: not compared (the watchdog does not go back on its own; a person can)" if check.get("unseen")
                            else f"databases: cannot be read now{needs}" if check.get("unreadable")
                            else "databases: not recorded when that release ran")


def foreseen(p, ctx, app: str, env: str, spec: dict, *, automatic: bool = False, accepted: bool = False) -> tuple[dict, dict]:
    """(what going back to `spec` meets, what the one rule says to that): for the rollback itself and for whoever asks
    beforehand. The first carries `why` (what a person would be asked for, else None) and `kind`. Up to 0.26 the dry run looked at the
    database alone: past a destructive release that left the schema as it was it saw nothing, and past an expansion it asked
    for a word that nobody needs (R14-236)."""
    check, kind = p.schema_check(ctx, app, env, spec), strongest(p.kinds_left(ctx, app, env, spec["release"]))
    d = retreat_decision(check, automatic=automatic, accepted=accepted, kind=kind,
                         recovery=p.active_spec_env(ctx, app, env).get("recovery", "integrity"))
    return {**check, "why": d["why"], "kind": kind}, d


def admit_rollback(p, ctx, app: str, env: str, spec: dict, *, automatic: bool, accepted: bool = False) -> None:
    """A rollback to release `spec`, by the one rule (retreat_decision): returns when it may go ahead, raises
    RollbackHeld with the reason and what a person can do when it may not."""
    rid, name = spec["release"][:12], f"{app}/{env}"
    check, d = foreseen(p, ctx, app, env, spec, automatic=automatic, accepted=accepted)
    kind = check["kind"]
    if check["state"] != "none":
        ctx.event("rollback.schema", app=app, env=env, release=spec["release"], state=check["state"],
                  changes=check["changes"][:10], accepted=bool(accepted))
    if d.get("note"):
        p.step(ctx, "database", d["note"])
    if d["go"]:
        return
    force = f"pctl rollback {app} {env} --schema-changed-ok"
    by_itself = " automatically" if automatic else ""
    what = "; ".join(check["changes"][:5])
    if kind in HARD:
        restore = " (an irreversible one needs a restore: pctl service backup list)" if kind == "irreversible" else ""
        raise p.RollbackHeld(f"{name}: not rolled back to {rid}{by_itself}: {d['why']}", check,
                             hint=f"{a(kind)} migration: check that {rid} reads the database as it is now{restore}, then "
                                  f"{force}; or fix forward (docs/rollback.md, \"Migration declarations\")")
    if check.get("unseen"):
        raise p.RollbackHeld(f"{name}: not rolled back to {rid} automatically: {d['why']} ({what})", check,
                             hint=f"decide: pctl rollback {app} {env}, or fix forward. For the next time: [migration] kind = "
                                  f"\"none\" in paas.toml on releases that change no data, or recovery = \"availability\" "
                                  f"in [env.{env}], lets the watchdog go back (docs/rollback.md)")
    if check["state"] == "unknown" and automatic:
        raise p.RollbackHeld(f"{name}: not rolled back to {rid} automatically: the database could not be compared with "
                             f"what it ran on ({what})", check,
                             hint=f"decide: pctl rollback {app} {env} (a person sees the comparison), or fix forward; "
                                  f"recovery = \"availability\" in paas.toml lets the watchdog go ahead (docs/rollback.md)")
    if check["state"] == "unknown":
        raise p.RollbackHeld(f"{name}: {d['why']}: {what}", check,
                             hint=f"bring the database back first (pctl service list), or, if {rid} works without that "
                                  f"comparison: {force} (docs/rollback.md)")
    if check.get("rehearsed"):
        raise p.RollbackHeld(f"{name}: not rolled back to {rid}{by_itself}: {what}", check,
                             hint=f"fix forward, or put the data back first (pctl recovery list); if the difference does not matter: {force} "
                                  "(docs/rollback.md, \"Rehearsal\")")
    if (check.get("epoch") or {}).get("ok") is False:
        raise p.RollbackHeld(f"{name}: not rolled back to {rid}{by_itself}: {what}", check,
                             hint=f"put the data back first (a recovery point, then pctl data {app} {env} --set N), fix forward, or, "
                                  f"if {rid} does read it: {force} (docs/rollback.md, \"Data epochs\")")
    if automatic:
        raise p.RollbackHeld(f"{name}: not rolled back to {rid} automatically: the database changed since it ran ({what})",
                             check, hint=f"decide: {force}, or fix forward (docs/rollback.md)")
    raise p.RollbackHeld(f"{name}: the database changed since {rid} ran: {what}"
                         + (" (the newer release declared no schema change)" if kind == "none" else ""), check,
                         hint=f"older code on a newer schema can fail or write wrong data. If it is compatible: {force} "
                              "(docs/rollback.md)")


def compare(then: dict | None, now: dict | None) -> dict:
    """{'state': 'same' | 'changed' | 'unknown' | 'none', 'changes': [plain sentences]}; an unknown carries
    'unreadable' when a database that was measured then cannot be now."""
    if isinstance(then, dict) and MISMATCH in then:
        return {"state": "unknown", "changes": [str(then[MISMATCH])]}
    def schema(d):
        return {k: v for k, v in (d or {}).items() if isinstance(v, dict) and not v.get("schemaless")}
    now_s, then_s = schema(now), schema(then)
    if not now_s and not then_s:
        return {"state": "none", "changes": []}   # no PostgreSQL binding then or now: with_unseen says what that means
    if then is None:
        return {"state": "unknown", "changes": ["no schema was recorded when this release ran (before 0.17, or not measured)"]}
    changes, unknown = [], False
    unreadable = {"unreadable": True} if any("unknown" not in was and (n not in now_s or "unknown" in now_s[n])
                                             for n, was in then_s.items()) else {}
    for name in sorted(set(then_s) - set(now_s)):          # a database it ran with that cannot be seen now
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
            diff = sorted(k for k in set(old.get("sections") or {}) | set(cur.get("sections") or {}) if not section_same(old, cur, k))
            if diff or not is_copy(old, cur):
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
        return {"state": "unknown", "changes": changes, **unreadable}
    if not changes:
        return {"state": "same", "changes": changes}
    ok, why = expand_consistent(then, now)
    return {"state": "changed", "changes": changes, "expand_ok": ok, **({"not_expand": why[:5]} if why else {})}


def on_another(p, ctx, service: str) -> list[dict]:
    """The releases that serve on a database of `service` whose schema is not the one they went live on, each with what differs. Asked
    once its data was put back: a migration made since is not in it, and no ledger need know of it (an app may migrate when it starts)."""
    out = []
    for app, env in p.all_active(ctx):
        rid = (ctx.active(app, env) or {}).get("release") or "-"
        binds = ((p.stored_spec(ctx, app, env, rid) or {}).get("meta") or {}).get("bindings") or {}
        binds = {k: b for k, b in binds.items() if isinstance(b, dict) and b.get("service") == service}
        then = recorded_for(p, ctx, app, env, rid) if binds else None
        if not isinstance(then, dict):
            continue
        cmp = compare({k: v for k, v in then.items() if k in binds or k == MISMATCH}, measure(p, ctx, {"meta": {"bindings": binds}}))
        if cmp["state"] == "changed":
            out.append({"app": app, "env": env, "release": rid, "changes": cmp["changes"][:4]})
    return out
