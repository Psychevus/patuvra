"""Catch-up after an import: the writes a hosted source took between the import's snapshot and the moment its
app moved to the plane, carried over row by row without stopping the app.

The import copies one instant of the source; the app keeps writing there until its traffic moves. Right after a
successful import (before anything writes to the plane) `baseline` records a hash of every carried row: the
plane IS the source at the snapshot then. It also opens a gap in the plane's sequences, so a row the plane creates
later cannot take a number the source handed out in the meantime. After the switch, `diff` compares three
states per row -- the baseline, the source now, the plane now -- and `apply` copies the source's inserts and
updates onto rows the plane has not changed since. A row both sides changed is reported, never merged; the
source's deletes are applied only when asked; Storage objects (whose bytes live beside the rows) are reported.

Rows are keyed by md5 of their primary key's text and compared by md5 of their text, under the import proof's
session settings (FP_SET), so equal values hash equally on both servers. Values are never printed or stored:
the baseline holds hashes only (0600, root). The plane is written as supabase_admin with
session_replication_role = replica, as logical replication does: no trigger fires twice and foreign keys are
the source's business; each table goes in one transaction that first checks its rows are still what the diff
saw."""
import json
import os
import re
import subprocess
from pathlib import Path

import supabase as _sb
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees (R11-12)

# run history is each plane's own: the source's runs after the switch are not the plane's
CATCHUP_SKIP = ("cron.job_run_details",)
# rows whose files live beside them (copied by the import's Storage step, not here)
REPORT_ONLY = ("storage.objects",)
DEFAULT_SEQUENCE_GAP = 1_000_000
BASELINE = "catchup-baseline.json"

TABLES_JSON_SQL = """SELECT coalesce(json_agg(json_build_object('t', format('%I.%I', n.nspname, c.relname),
    'cols', (SELECT array_agg(quote_ident(a.attname) ORDER BY a.attnum) FROM pg_attribute a
             WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = ''),
    'pk', (SELECT array_agg(quote_ident(a.attname) ORDER BY k.ord) FROM pg_index i
           CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY k(attnum, ord)
           JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum
           WHERE i.indrelid = c.oid AND i.indisprimary)) ORDER BY 1), '[]')
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind = 'r' AND {scope}"""


class CatchupError(Exception):
    pass


def _scope(storage: bool) -> str:
    return f"n.nspname !~ '^pg_' AND {_sb.data_scope_sql(storage)}"


def _row(alias: str, cols: list) -> str:
    return "ROW(" + ", ".join(f"{alias}.{c}" for c in cols) + ")::text"


def hash_sql(i: int, t: dict) -> str:
    """'<i>\\t<md5 of key>\\t<md5 of row>' per row; no primary key: one '<i>\\t\\t<table fingerprint>' line."""
    if not t.get("pk"):
        return (f"COPY (SELECT {i}, '', count(*)::text || ':' || coalesce(sum(('x' || left(md5({_row('r', t['cols'])}), 16))"
                f"::bit(64)::bigint), 0)::text FROM {t['t']} AS r) TO STDOUT")
    return f"COPY (SELECT {i}, md5({_row('r', t['pk'])}), md5({_row('r', t['cols'])}) FROM {t['t']} AS r) TO STDOUT"


def collect(lines: list, tables: list) -> dict:
    out = {t["t"]: {} for t in tables}
    for line in lines:
        i, k, h = line.split("\t")
        out[tables[int(i)]["t"]][k] = h
    return out


def read_rows(q, tables: list) -> dict:
    q(_sb_fp_set())
    lines = []
    for i, t in enumerate(tables):
        lines += q(hash_sql(i, t), many=True)
    return collect(lines, tables)


def _sb_fp_set() -> str:
    from services import FP_SET
    return FP_SET


def table_list(q, storage: bool) -> list:
    q("SET search_path = pg_catalog")
    tables = json.loads(q(TABLES_JSON_SQL.format(scope=_scope(storage))) or "[]")
    return [t for t in tables if t["t"].replace('"', "") not in CATCHUP_SKIP and t.get("cols")]


def baseline_path(ctx, name: str) -> Path:
    from services import state_dir
    return state_dir(ctx) / name / BASELINE


def open_sequence_gap(q, storage: bool, gap: int) -> list:
    """Advance every carried sequence by gap (skipping one too close to its limit): ids the plane hands out later
    start above anything the source can hand out before the switch."""
    if gap <= 0:
        return []
    excluded = "|".join(re.escape(x).replace("\\*", ".*") for x in _sb.data_excluded(storage))
    out = q(f"""SELECT format('%I.%I', schemaname, sequencename), setval(format('%I.%I', schemaname, sequencename)::regclass,
        coalesce(last_value, start_value) + {int(gap)}, true) FROM pg_sequences
        WHERE schemaname !~ '^({excluded})$' AND increment_by > 0
          AND max_value - coalesce(last_value, start_value) > {int(gap)} * 100""", many=True)
    return sorted(x.split("|")[0] for x in out)


def baseline(p, ctx, svc: dict, gap: int = DEFAULT_SEQUENCE_GAP) -> dict:
    """Run right after a successful import, before anything writes to the plane."""
    storage = "storage" in (svc.get("components") or [])
    sess = _sb.local_session(svc["container"])
    try:
        tables = table_list(sess.q, storage)
        rows = read_rows(sess.q, tables)
        advanced = open_sequence_gap(sess.q, storage, gap)
    finally:
        sess.close()
    # the services tree is the broker's to write: through <name>.tmp, opened with O_TRUNC by name, root overwrote
    # whatever a planted link named, up to 0.21.0 (R9-5). write_atomic reaches it without links
    p.write_atomic(baseline_path(ctx, svc["name"]),
                   json.dumps({"ts": p.iso(), "service": svc["name"], "storage": storage, "tables": tables, "rows": rows,
                               "sequence_gap": gap, "sequences_advanced": advanced}))
    return {"tables": len(tables), "rows": sum(len(v) for t, v in rows.items() if v and "" not in v),
            "sequence_gap": gap, "sequences_advanced": len(advanced)}


def three_way(base: dict, src: dict, dst: dict) -> dict:
    """One table, keyed rows: what the source changed since the base and what of it can be applied."""
    ins = [k for k in src if k not in base and dst.get(k) != src[k]]
    upd = [k for k in src if k in base and src[k] != base[k] and dst.get(k) != src[k]]
    dele = [k for k in base if k not in src and k in dst]
    return {"apply_insert": [k for k in ins if k not in dst],
            "insert_conflicts": [k for k in ins if k in dst],
            "apply_update": [k for k in upd if dst.get(k) == base[k]],
            "update_conflicts": [k for k in upd if dst.get(k) != base[k]],
            "apply_delete": [k for k in dele if dst[k] == base[k]],
            "delete_conflicts": [k for k in dele if dst[k] != base[k]],
            "plane_changes": sum(1 for k in set(base) | set(dst) if base.get(k) != dst.get(k) and src.get(k) != dst.get(k))}


def _source(source_url: str, network: str):
    conn = _sb.parse_pg_url(source_url)
    return conn, _sb._remote_prefix(list(conn), network)


def diff(p, ctx, svc: dict, source_url: str, network: str = "bridge") -> tuple:
    path = baseline_path(ctx, svc["name"])
    if not path.exists():
        raise CatchupError(f"no catch-up baseline for {svc['name']}: it is recorded by a successful import (and removed by a reset)")
    b = safefs.load_json(path)
    tables, storage = b["tables"], b["storage"]
    conn, prefix = _source(source_url, network)
    src_sess = _sb.Session(prefix + ["psql", "-X", "-q", "-At"], env=conn)
    try:
        role = _sb.source_dump_role(conn)
        src_sess.q("BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        if role:
            src_sess.q(f"SET LOCAL ROLE {role}")
        src_tables = {t["t"]: t for t in table_list(src_sess.q, storage)}
        same = [t for t in tables if src_tables.get(t["t"], {}).get("cols") == t["cols"]
                and src_tables.get(t["t"], {}).get("pk") == t.get("pk")]
        src = read_rows(src_sess.q, same)
    finally:
        src_sess.close()
    dst_sess = _sb.local_session(svc["container"])
    try:
        dst = read_rows(dst_sess.q, same)
    finally:
        dst_sess.close()
    report, keyless, skipped = {}, [], sorted(t["t"] for t in tables if t not in same)
    for t in same:
        name = t["t"]
        if not t.get("pk"):
            if b["rows"].get(name) != src.get(name):
                keyless.append(name)
            continue
        r = three_way(b["rows"].get(name) or {}, src.get(name) or {}, dst.get(name) or {})
        if any(r[k] for k in r if k != "plane_changes"):
            r["report_only"] = name.replace('"', "") in REPORT_ONLY
            report[name] = r
    return report, {t["t"]: t for t in same}, {"baseline_ts": b["ts"], "changed_without_primary_key": keyless,
                                               "skipped_columns_differ": skipped}


def summary(report: dict) -> dict:
    return {t: {k: (len(v) if isinstance(v, list) else v) for k, v in r.items() if v} for t, r in report.items()}


def _in_list(keys: list) -> str:
    assert all(re.fullmatch(r"[0-9a-f]{32}", k) for k in keys)
    return ", ".join(f"'{k}'" for k in keys)


def apply_table(p, svc: dict, source_url: str, network: str, t: dict, r: dict, deletes: bool) -> dict:
    """One table in one plane transaction: the rows to replace must still hold the baseline's content, and the
    rows to insert must still be absent; otherwise nothing of this table is written."""
    from services import FP_SET
    keys = r["apply_insert"] + r["apply_update"]
    conn, prefix = _source(source_url, network)
    data = b""
    if keys:
        role = _sb.source_dump_role(conn)
        sql = (f"{FP_SET}\nBEGIN READ ONLY;\n" + (f"SET LOCAL ROLE {role};\n" if role else "") +
               f"COPY (SELECT {', '.join('r.' + c for c in t['cols'])} FROM {t['t']} AS r "
               f"WHERE md5({_row('r', t['pk'])}) IN ({_in_list(keys)})) TO STDOUT;\nCOMMIT;\n")
        res = subprocess.run(prefix + ["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1"], input=sql.encode(), capture_output=True,
                             env={**os.environ, **conn})
        if res.returncode != 0:
            raise CatchupError(f"{t['t']}: reading the source rows failed: {res.stderr.decode(errors='replace')[-200:]}")
        data = res.stdout
        got = data.count(b"\n")
        if got != len(keys):
            raise CatchupError(f"{t['t']}: the source returned {got} of {len(keys)} rows (changed meanwhile): run apply again")
    want = [(k, h) for k, h in r["_base"].items()]             # rows replaced or deleted: content the plane must still hold
    vals = ", ".join(f"('{k}', '{h}')" for k, h in want) or "(NULL, NULL)"
    absent = r["apply_insert"]
    script = (f"{FP_SET}\nBEGIN;\nSET LOCAL session_replication_role = replica;\n"
              f"CREATE TEMP TABLE _catchup_want (k text, h text) ON COMMIT DROP;\n"
              f"INSERT INTO _catchup_want VALUES {vals};\n"
              f"DO $catchup$ DECLARE n bigint; BEGIN\n"
              f"  DELETE FROM {t['t']} AS r USING _catchup_want w WHERE md5({_row('r', t['pk'])}) = w.k AND md5({_row('r', t['cols'])}) = w.h;\n"
              f"  GET DIAGNOSTICS n = ROW_COUNT;\n"
              f"  IF n <> (SELECT count(*) FROM _catchup_want WHERE k IS NOT NULL) THEN\n"
              f"    RAISE EXCEPTION 'catch-up: plane rows changed since the diff'; END IF;\n"
              + (f"  IF EXISTS (SELECT 1 FROM {t['t']} AS r WHERE md5({_row('r', t['pk'])}) IN ({_in_list(absent)})) THEN\n"
                 f"    RAISE EXCEPTION 'catch-up: the plane created a row with a key the source inserted'; END IF;\n" if absent else "")
              + f"END $catchup$;\n").encode()
    if data:
        script += f"COPY {t['t']} ({', '.join(t['cols'])}) FROM STDIN;\n".encode() + data + b"\\.\n"
    script += b"COMMIT;\n"
    res = subprocess.run(["docker", "exec", "-i", svc["container"], "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-h",
                          "/var/run/postgresql", "-U", "supabase_admin", "-d", "postgres"], input=script, capture_output=True)
    if res.returncode != 0:
        err = res.stderr.decode(errors="replace")
        m = re.search(r"ERROR:\s+(.*)", err)
        raise CatchupError(f"{t['t']}: not applied (nothing of it written): {(m.group(1) if m else err)[:200]}")
    return {"inserted": len(r["apply_insert"]), "updated": len(r["apply_update"]),
            "deleted": len(r["apply_delete"]) if deletes else 0}


def catch_up(p, ctx, svc: dict, source_url: str, network: str = "bridge", apply: bool = False, deletes: bool = False,
             exclude: tuple = ()) -> dict:
    if svc["kind"] != "supabase":
        raise CatchupError("catch-up needs a supabase service")
    report, tables, extra = diff(p, ctx, svc, source_url, network)
    out = {"service": svc["name"], "applied": {}, "failed": {}, "excluded": sorted(exclude), **extra}
    out["before"] = summary(report)
    if not apply:
        out["ok"] = True
        return out
    # a fingerprint per row: a large database's baseline is legitimately many values (within the 64 MiB read bound)
    base = safefs.load_json(baseline_path(ctx, svc["name"]), values=12_000_000)["rows"]
    for name, r in report.items():
        if r["report_only"] or name.replace('"', "") in exclude:
            continue
        if not deletes:
            r["apply_delete"] = []
        if not (r["apply_insert"] or r["apply_update"] or r["apply_delete"]):
            continue
        r["_base"] = {k: base[name][k] for k in r["apply_update"] + r["apply_delete"]}
        try:
            out["applied"][name] = apply_table(p, svc, source_url, network, tables[name], r, deletes)
        except CatchupError as e:
            out["failed"][name] = str(e)
    after, _, _ = diff(p, ctx, svc, source_url, network)
    out["left"] = summary(after)
    out["ok"] = not out["failed"]
    ctx.event("service.catch_up", service=svc["name"], tables=len(out["applied"]), failed=len(out["failed"]),
              by=ctx.actor or "cli")
    return out
