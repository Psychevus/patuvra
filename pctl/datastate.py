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
    ledgers = {}
    for name, table, sql in LEDGERS:
        if table not in found:
            continue
        try:
            entries = [e for e in (q(sql) or "").split("\n") if e]
        except Exception:                          # a table of that name that is not this tool's ledger
            continue
        ledgers[name] = {"count": len(entries), "digest": _digest(entries), "tail": entries[-TAIL:]}
    return {"schema": _digest(sections), "sections": sections, "ledgers": ledgers,
            **({"items": items} if items is not None else {})}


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
        cur = p.read_json(path, {}) or {}
        runs = [r for r in (cur.get("runs") or []) if isinstance(r, dict) and r.get("release") != release]
        cur = {"runs": [{"release": release, "ts": p.iso(), "data": data}, *runs][:DATA_KEPT]}
        p.write_atomic(path, json.dumps(cur, sort_keys=True), mode=0o600)
    except Exception as e:  # noqa: BLE001
        p.log("warn", "root's copy of a release's database measurement was not written", app=app, env=env,
              error=str(e)[:160])


def recorded_for(p, ctx, app: str, env: str, release: str) -> dict | None:
    """What the release saw the last time it went live: root's own copy when it has one (and the history's must agree
    with it), else the history's (a release that went live before 0.25, or a reader that is not root). A history that
    disagrees with root's copy is reported as {MISMATCH: ...}, which compare() reads as "could not compare"."""
    hist = recorded(ctx.history(app, env), release)
    try:
        cur = p.read_json(_copy_path(ctx, app, env), {}) or {}
    except Exception:  # noqa: BLE001 - not readable (the broker): the history alone, as before 0.25
        cur = {}
    mine = next((r for r in (cur.get("runs") or []) if isinstance(r, dict) and r.get("release") == release), None)
    if mine is None:
        return hist
    if hist is not None and _digest(hist) != _digest(mine.get("data")):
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
                if gone:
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
    * unknown: a person goes ahead (they see that it could not be compared); the watchdog holds unless the environment
      chose recovery = "availability".
    0.23 applied this to rollbacks only; a canary's retreat (the watchdog's, and Bridge's) routed every request back to
    the previous release and removed the canary before it looked at the database at all.

    0.25 (the review's directive, section 5): `kind` is what the releases being left declared (strongest()), and
    `consistent` whether what changed looks like an expansion (expand_consistent()).
    * destructive / irreversible: a person decides, whatever the fingerprint says: an unchanged schema does not show
      that data the newer release rewrote can be read by the older one.
    * changed and declared "none": the declaration is contradicted; held as any change is.
    * changed, declared "expand" and consistent with it: a person may go back without --schema-changed-ok (told what
      was and was not checked); the watchdog only where the environment chose recovery = "availability"."""
    state = (check or {}).get("state") or "unknown"
    consistent = bool((check or {}).get("expand_ok")) if consistent is None else consistent
    out = {"state": state, "kind": kind, "why": None, "note": None}
    if accepted:
        if kind == "irreversible":
            out["note"] = "the newer release declared an irreversible migration: older code may need a restore"
        return {**out, "go": True}
    if kind in HARD:
        return {**out, "go": False, "why": f"a release being left declared a {kind} migration: going back to older "
                                            "code needs a person, whatever the schema fingerprint shows"}
    if state in ("same", "none"):
        return {**out, "go": True}
    if state == "changed":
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
    if automatic and recovery == "integrity":
        return {**out, "go": False, "why": "the database could not be compared with what the older release ran on"}
    return {**out, "go": True}


def compare(then: dict | None, now: dict | None) -> dict:
    """{'state': 'same' | 'changed' | 'unknown' | 'none', 'changes': [plain sentences]}."""
    if isinstance(then, dict) and MISMATCH in then:
        return {"state": "unknown", "changes": [str(then[MISMATCH])]}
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
    if not changes:
        return {"state": "same", "changes": changes}
    ok, why = expand_consistent(then, now)
    return {"state": "changed", "changes": changes, "expand_ok": ok, **({"not_expand": why[:5]} if why else {})}
