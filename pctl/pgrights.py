"""With whose rights the platform's own SQL runs in an app's database.

The database belongs to the app: every view, function, cast, index expression and setting in it is the app's to write, and PostgreSQL
runs what a query meets on its way with the rights of whoever asks. Up to 0.27 that was the superuser of an engine many apps share: a view
named like a migration ledger, a cast of a table's row type or a function called md5 in a schema the database names first made its app the
superuser with the next deploy or the next backup, and with that the owner of every other app's data (R15-96).

So the superuser asks the catalogue only (services._exec, its search path pinned). Rows are read, and those of a copy written, by a role that
is made for the one session: it may do that in this one database, nothing anywhere else, and is gone afterwards. `SET ROLE` within a session of
the superuser is no such thing: the function that is called says RESET ROLE."""
from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import subprocess
import time

READ, LOAD = "paas-read-", "paas-load-"
NAMES = "^paas-(read|load)-[0-9a-f]{20}$"            # PostgreSQL's and Python's: none of these is in a backup
LEFT_S = 86400                                       # how old one has to be to be a leftover: a load of hours has moments without a session of it


class Session:
    """psql, driven line by line in a container: it holds a snapshot, and every query runs in the one session."""
    Error: type[Exception] = RuntimeError

    def __init__(self, cmd: list[str], env: dict | None = None):
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     env={**os.environ, **(env or {})})
        self.out, self.err, self.n = b"", b"", 0

    def q(self, sql: str, many: bool = False, timeout: float = 1800):
        """One statement; returns its last output line (all lines with many=True); raises on an error."""
        import select
        self.n += 1
        marker = f"__paas_end_{self.n}__".encode()
        with contextlib.suppress(BrokenPipeError):            # it has ended: why is read below
            self.proc.stdin.write((sql.strip().rstrip(";") + ";\n\\echo " + marker.decode() + "\n").encode())
            self.proc.stdin.flush()
        end = time.monotonic() + timeout
        out_fd, err_fd = self.proc.stdout, self.proc.stderr
        while marker not in self.out:
            left = end - time.monotonic()
            if left <= 0:
                raise self.Error("query timed out")
            ready, _, _ = select.select([out_fd, err_fd], [], [], left)
            for f in ready:
                chunk = os.read(f.fileno(), 1 << 20)
                if not chunk:
                    if f is out_fd:
                        self.err += err_fd.read()
                    raise self.Error("psql session ended: " + self.err.decode(errors="replace").strip()[-300:])
                if f is err_fd:
                    self.err += chunk
                else:
                    self.out += chunk
        while select.select([err_fd], [], [], 0.05)[0]:     # an error is written just before the marker
            chunk = os.read(err_fd.fileno(), 1 << 20)
            if not chunk:
                break
            self.err += chunk
        body, _, self.out = self.out.partition(marker + b"\n")
        err, self.err = self.err, b""
        if b"ERROR" in err or b"FATAL" in err:
            raise self.Error(err.decode(errors="replace").strip()[-300:])
        lines = [x for x in body.decode().splitlines() if x != ""]
        return lines if many else (lines[-1] if lines else "")

    def close(self) -> None:
        try:
            self.proc.stdin.write(b"COMMIT;\n\\q\n")
            self.proc.stdin.close()
            self.proc.wait(timeout=30)
        except Exception:  # noqa: BLE001
            self.proc.kill()
            self.proc.wait()
        finally:
            self.proc.stdout.close()
            self.proc.stderr.close()


def lit(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def pinned() -> list[str]:
    """For `docker exec`: a session that finds PostgreSQL's own functions whatever the database it opens says about its search path, and that is not
    counted among the app's slowest queries."""
    return ["-e", "PGOPTIONS=-c search_path=pg_catalog,pg_temp -c pg_stat_statements.track=none"]


# ---------------------------------------------------------------------------------------------------- one role for one session
MAKE = """DO $$ DECLARE owner name; BEGIN
  SELECT r.rolname INTO owner FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba WHERE d.datname = {db} AND NOT r.rolsuper AND r.rolname !~ '^pg_';
  CREATE ROLE "{role}" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION INHERIT BYPASSRLS PASSWORD '{word}';
  GRANT {may} TO "{role}";
  IF owner IS NOT NULL THEN EXECUTE format('GRANT %I TO %I WITH INHERIT TRUE, SET TRUE', owner, '{role}'); END IF;
  IF EXISTS (SELECT 1 FROM pg_database WHERE datname = {db}) AND NOT has_database_privilege('{role}', {db}, 'CONNECT') THEN EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', {db}, '{role}'); END IF;
END $$;
SELECT count(*) FROM pg_database d, aclexplode(d.datacl) a WHERE a.grantee = '"{role}"'::regrole;"""
LEFT = f"""SELECT coalesce(json_object_agg(r.rolname, (SELECT coalesce(json_agg(DISTINCT d.datname), '[]') FROM pg_shdepend s JOIN pg_database d ON
 d.oid = s.dbid WHERE s.refclassid = 'pg_authid'::regclass AND s.refobjid = r.oid AND d.datallowconn)), '{{}}') FROM pg_roles r WHERE r.rolname ~ '{NAMES}'
 AND ('x' || lpad(substr(r.rolname, 11, 8), 16, '0'))::bit(64)::bigint < extract(epoch FROM now()) - {LEFT_S}
 AND NOT EXISTS (SELECT 1 FROM pg_stat_activity a WHERE a.usesysid = r.oid)"""


def name(kind: str) -> str:
    """It says when it was made."""
    return f"{kind}{int(time.time()):08x}{secrets.token_hex(6)}"


def left(role: str) -> bool:
    """As LEFT asks it, for the engine that cannot."""
    return bool(re.match(NAMES, role)) and int(role[len(READ):][:8], 16) < time.time() - LEFT_S


def _end(S, p, svc: dict, role: str, dbs: list[str]) -> None:
    """Its sessions are ended, what it was given in `dbs` and of the databases themselves is taken back, and what a function of the app made in its name goes."""
    S._exec(p, svc, f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{role}'")
    there = json.loads(S._exec(p, svc, "SELECT coalesce(json_agg(datname), '[]') FROM pg_database WHERE datallowconn"))
    for db in [d for d in dict.fromkeys([*dbs, "postgres"]) if d in there]:
        S._exec(p, svc, f'SET lock_timeout = \'20s\'; DROP OWNED BY "{role}" CASCADE;', db=db)
    S._exec(p, svc, f'DROP ROLE IF EXISTS "{role}";')


@contextlib.contextmanager
def role(S, p, svc: dict, db: str, kind: str):
    """(name, password, let in?) of a role for one piece of work in `db`: a member of the database's owner, whose functions it may call. `let in`: it was
    given the right to connect, because neither everybody nor the owner has it."""
    for old, dbs in json.loads(S._exec(p, svc, LEFT).strip() or "{}").items():           # of a run that was killed
        with contextlib.suppress(p.PctlError, subprocess.SubprocessError):            # the next one tries again
            _end(S, p, svc, old, dbs)
    me, word = name(kind), secrets.token_urlsafe(24)
    may = "pg_read_all_data" if kind == READ else "pg_read_all_data, pg_write_all_data"
    n = S._exec(p, svc, MAKE.format(role=me, word=word, may=may, db=lit(db)) + (f'\nALTER ROLE "{me}" SET lo_compat_privileges = on;' if kind == LOAD else ""))
    try:
        yield me, word, n.strip().splitlines()[-1:] != ["0"]
    finally:
        with contextlib.suppress(p.PctlError, subprocess.SubprocessError):            # a leftover: see above
            _end(S, p, svc, me, [db])


def without(roles_sql: str) -> str:
    """`pg_dumpall --roles-only`, but for the roles that are here for a moment."""
    one = f'"{NAMES[1:-1]}"'
    return "".join(ln for ln in roles_sql.splitlines(keepends=True) if not re.match(rf'(?:CREATE|ALTER) ROLE {one}|GRANT .* TO {one}', ln))


# ------------------------------------------------------------------------------------------------------------------ reading
FULL = re.compile(r"too many (?:clients|connections)|connection slots")


class Reader:
    """Queries in one database, each in a transaction of its own that can change nothing; `at_once` holds one moment for all that follow."""

    def __init__(self, sess: Session):
        self.sess, self.held = sess, False

    def at_once(self, settings: str) -> str:
        """The name of the moment, for pg_dump."""
        self.sess.q(settings)
        self.sess.q("BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        self.held = True
        return self.sess.q("SELECT pg_export_snapshot()")

    def q(self, sql: str, many: bool = False, timeout: float = 1800):
        if self.held:
            return self.sess.q(sql, many, timeout)
        return self.sess.q("BEGIN READ ONLY;\n" + sql.strip().rstrip(";") + ";\nCOMMIT", many, timeout)


@contextlib.contextmanager
def reading(S, p, svc: dict, db: str, tries: int = 10):
    """The rows of a database, asked by a role that may read them and nothing else. It keeps the search path the database has: what an expression is
    written as depends on it, and the shape of a schema is compared across releases."""
    with role(S, p, svc, db, READ) as (me, word, let_in):
        for n in range(tries):
            sess = S.Session(["docker", "exec", "-i", "-e", "PGPASSWORD", svc["container"], "psql", "-X", "-q", "-At", "-F", "\t", "-U", me, "-d", db],
                             {"PGPASSWORD": word})
            try:
                sess.q("SELECT 1", timeout=60)
                break
            except S.ServiceError as e:
                sess.close()
                if n + 1 == tries or not FULL.search(str(e)):
                    raise
                time.sleep(1)
        try:
            if let_in:                 # it is in: a dump that is written from here on would hold that right, and no other engine has the role
                S._exec(p, svc, f'REVOKE CONNECT ON DATABASE "{db.replace(chr(34), chr(34) * 2)}" FROM "{me}"')
            yield Reader(sess)
        finally:
            sess.close()
