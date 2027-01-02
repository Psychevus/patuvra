"""A dump of PostgreSQL put into an engine without giving what is in it the engine.

What an app put in its database runs while the database is made again: a check or a generated column calls its function for each row, a partition's
bound of a domain runs the domain's check when it is written down, a foreign key is proved by a query. Up to 0.27 all of it ran as the superuser,
or as a role the superuser had put on for a while (`SET ROLE`), which a function takes off again: an app was the superuser of the engine it was
restored into, or of the live one as soon as a preview was seeded from it (R15-98).

`archive` goes by the dump's own list of what is in it. The superuser makes the database, its schemas and extensions and what a superuser owns, none
of which runs anything of the app's; the app's own things, and every row and key, are made by a role for this one load (pgrights.LOAD), a member of the
roles that own them. A table a person made as the superuser is that role's while its rows and keys come.

`script` is the same for a dump that is SQL (an export's): only its opening, up to the first thing that could be the app's words, is the superuser's."""
from __future__ import annotations

import contextlib
import hashlib
import itertools
import json
import re

import pgrights

# what the superuser alone may make, or makes without running anything; with the catalogue it is listed under, because a name in the list is the app's
MADE = {("SCHEMA", 2615), ("EXTENSION", 3079), ("CAST", 2605)}
RIGHTS = {("ACL", 0), ("ACL LANGUAGE", 0), ("ACL LARGE OBJECTS", 0), ("DEFAULT ACL", 826), ("SECURITY LABEL", 0)}
ROWS = ("TABLE DATA", "SEQUENCE SET", "BLOBS", "BLOB METADATA", "BLOB COMMENTS", "BLOB")
AFTER = ("FK CONSTRAINT", "CHECK CONSTRAINT", "CONSTRAINT", "INDEX ATTACH", "INDEX", "STATISTICS", "RULE", "TRIGGER", "POLICY", "ROW SECURITY",
         "PUBLICATION TABLES IN SCHEMA", "PUBLICATION TABLE", "PUBLICATION", "SUBSCRIPTION TABLE", "SUBSCRIPTION")
# what calls the app's functions while it is made: never the superuser, whoever owns it
RUNS = ("TABLE DATA", "SEQUENCE SET", "BLOBS", "FK CONSTRAINT", "CHECK CONSTRAINT", "CONSTRAINT", "INDEX ATTACH", "INDEX", "TABLE ATTACH")
NOTHING_OWN = ("TABLE DATA", "SEQUENCE SET", "TABLE ATTACH", "INDEX ATTACH", "MATERIALIZED VIEW DATA")        # in no catalogue: else a table in a schema "DATA"
KINDS = sorted({k for k, _ in MADE | RIGHTS} | {*ROWS, *AFTER, *RUNS, *NOTHING_OWN, "EVENT TRIGGER", "COMMENT"}, key=len, reverse=True)
_ENTRY = re.compile(r"(\d+); (\d+) \d+ (.*)", re.DOTALL)
ITSELF = re.compile(r"DATABASE(?: PROPERTIES)? - |(?:ACL|COMMENT|SECURITY LABEL) - DATABASE ")


def entries(listing: str, roles: dict[str, bool]) -> list[tuple[str, str, int, str | None, str]]:
    """`pg_restore --list`: (number, kind, catalogue, owner, its text). `roles`: {name: superuser?} of the engine. Names stand in it as the app gave them, so
    the owner is read from the line's end; "" for what is nobody's, None for a role that is not there."""
    out = []
    for m in map(_ENTRY.fullmatch, listing.splitlines()):
        if m:
            table, text = int(m[2]), m[3]
            kind = next((k for k in KINDS if text.startswith(k + " ") and not (table and k in NOTHING_OWN)), "")
            owner = "" if text.endswith(" ") else max((r for r in roles if text.endswith(" " + r)), key=len, default=None)
            out.append((m[1], kind, table, owner, text))
    return out


def plan(listed: list, roles: dict[str, bool]) -> dict:
    """Who makes what, in the list's order. `itself`: the database with its owner, settings and rights. `first`: [(superuser?, numbers)] until the first row or
    key, then `rows`: every row, and the keys, by the role. After them, by the superuser, `rest`: rights and what else is its own. `views`: filled by the
    role, once the rights are there. `events` last."""
    out: dict = {"itself": [], "first": [], "rows": [], "rest": [], "views": [], "events": []}
    first = next((i for i, e in enumerate(listed) if e[1] in ROWS + AFTER), len(listed))
    for i, (num, kind, table, owner, text) in enumerate(listed):
        its = owner == "" or bool(owner) and (roles[owner] or owner.startswith("pg_"))
        su = kind not in RUNS and (its or (kind, table) in MADE | RIGHTS)
        if ITSELF.match(text) and table in (0, 1262):
            out["itself"].append(num)
        elif kind == "MATERIALIZED VIEW DATA":
            out["views"].append(num)
        elif (kind, table) == ("EVENT TRIGGER", 3466):
            out["events"].append(num)
        elif (kind, table) in RIGHTS or su and i >= first and kind not in ("BLOB METADATA", "BLOB"):
            out["rest"].append(num)
        elif i >= first and not su:
            out["rows"].append(num)
        elif out["first"] and out["first"][-1][0] == su:
            out["first"][-1][1].append(num)
        else:
            out["first"].append((su, [num]))
    return out


# ------------------------------------------------------------------------------------------------------------------------ one load
LEND = """SELECT json_build_object(
 'tables', (SELECT coalesce(json_agg(json_build_array(c.oid::bigint, pg_get_userbyid(c.relowner))), '[]') FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
   JOIN pg_roles r ON r.oid = c.relowner WHERE c.relkind IN ('r', 'p', 'm') AND r.rolsuper AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
   AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')),
 'rights', (SELECT coalesce(json_agg(x), '[]') FROM (SELECT json_build_array(format('CREATE ON SCHEMA %%I', n.nspname), quote_ident(r.rolname)) AS x FROM pg_namespace n
   CROSS JOIN pg_roles r WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' AND r.rolname = ANY(ARRAY[%(who)s]::name[]) AND NOT
   has_schema_privilege(r.oid, n.oid, 'CREATE') UNION ALL SELECT json_build_array(format('CONNECT ON DATABASE %%I', current_database()), quote_ident(%(me)s))
   WHERE NOT has_database_privilege(%(me)s, current_database(), 'CONNECT')) x))"""


def _name(ident: str) -> str:
    return '"' + ident.replace('"', '""') + '"'


def _owned(number: int, owner: str) -> str:
    return (f"DO $paas$ DECLARE t text; BEGIN SELECT format('ALTER TABLE %I.%I OWNER TO %I', n.nspname, c.relname, {pgrights.lit(owner)}) INTO t FROM pg_class c "
            f"JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.oid = {int(number)}; IF t IS NOT NULL THEN EXECUTE t; END IF; END $paas$;")


class Load:
    """The role of one load, and what is done as it. `owners`: the roles that own something in what is loaded."""

    def __init__(self, S, p, svc: dict, db: str, who: tuple[str, str, bool]):
        self.S, self.p, self.svc, self.db, self.name = S, p, svc, db, who[0]
        self.env, self.owners = S._with(PGPASSWORD=who[1]), []

    def __enter__(self) -> Load:
        return self

    def __exit__(self, *_) -> None:
        self.p.run(["docker", "exec", self.svc["container"], "rm", "-f", f"/tmp/{self.name}"], check=False)

    def su(self, *text: str) -> str:
        return self.S._exec(self.p, self.svc, "\n".join(text), db=self.db, timeout=600) if any(text) else ""

    @contextlib.contextmanager
    def lent(self):
        """While the role works: membership in the owners, the right to make something in each schema, and the tables of a superuser. Those are given back by
        number, not by name: what the app's functions do meanwhile puts nothing else in a table's place."""
        self.su(*(f"GRANT {_name(o)} TO {_name(self.name)} WITH INHERIT TRUE, SET TRUE;" for o in self.owners))
        got = json.loads(self.su(LEND % {"who": ", ".join(map(pgrights.lit, [*self.owners, self.name])), "me": pgrights.lit(self.name)}))
        self.su(*(f"GRANT {what} TO {who};" for what, who in got["rights"]), *(_owned(n, self.name) for n, _ in got["tables"]))
        try:
            yield
        finally:
            self.su(*(_owned(n, o) for n, o in got["tables"]), *(f"REVOKE {what} FROM {who};" for what, who in got["rights"]))

    def psql(self, *more: str) -> list[str]:
        return ["docker", "exec", "-i", "-e", "PGPASSWORD", self.svc["container"], *more, "-X", "-q", "-o", "/dev/null", "-U", self.name, "-d", self.db]

    def restore(self, numbers: list[str], su: bool, *more: str, db: str | None = None) -> list[str]:
        """The command that makes these entries of the archive on its stdin. What is behind the last row is read too: the sum is of the whole dump."""
        self.p.run(["docker", "exec", "-i", self.svc["container"], "sh", "-c", f"umask 077; cat > /tmp/{self.name}"], input="".join(n + ";\n" for n in numbers))
        return ["docker", "exec", "-i", *(pgrights.pinned() if su else ["-e", "PGPASSWORD"]), self.svc["container"], "sh", "-c", 'pg_restore "$@" && cat > /dev/null',
                "sh", "--exit-on-error", "-L", f"/tmp/{self.name}", "-U", "postgres" if su else self.name, *more, "-d", db or self.db]

    def run(self, head: bytes, numbers: list[str], su: bool) -> None:
        if numbers:
            with contextlib.nullcontext() if su else self.lent():
                self.p.run(self.restore(numbers, su), input=head, binary=True, timeout=7200, env=self.env)


def _head(p, svc: dict, out) -> tuple[bytes, str]:
    """As much of the archive as its list of contents needs, and the list."""
    head, more = b"", 1 << 20
    while True:
        got = out.read(more)
        head += got
        r = p.run(["docker", "exec", "-i", svc["container"], "pg_restore", "--list", "--create"], input=head, binary=True, check=False, timeout=600)
        if r.returncode == 0:
            return head, r.stdout.decode(errors="replace")
        if len(got) < more:
            raise p.PctlError(f"the dump cannot be read: {r.stderr.decode(errors='replace').strip()[-300:]}")
        more = len(head)


@contextlib.contextmanager
def _started(S, src: list[str], env: dict | None):
    a = S._start(src, env)
    try:
        yield a
    finally:
        if a.poll() is None:
            a.kill()
            a.wait()


def archive(S, p, svc: dict, db: str, src: list[str], create: bool, src_env: dict | None = None, timeout: int = 7200, then: str = "") -> tuple[str, int]:
    """A dump in PostgreSQL's own format, from the command `src`, in the engine `svc`: as the database it makes, with its owner, settings and rights (`create`),
    or in the one of that name there is. `then`: what the role does at the end. The dump's sum and size."""
    with pgrights.role(S, p, svc, db, pgrights.LOAD) as who, _started(S, src, src_env) as a, Load(S, p, svc, db, who) as load:
        head, listing = _head(p, svc, a.stdout)
        roles = json.loads(S._exec(p, svc, "SELECT json_object_agg(rolname, rolsuper) FROM pg_roles"))
        listed = entries(listing, roles)
        load.owners = sorted({e[3] for e in listed if e[3] and not roles[e[3]] and not e[3].startswith("pg_")})
        todo = plan(listed, roles)
        if create:
            p.run(load.restore(todo["itself"], True, "--create", db="postgres"), input=head, binary=True, timeout=600)
        for su, numbers in todo["first"]:
            load.run(head, numbers, su)
        with load.lent():
            digest, size, _ = S._pipe(a, load.restore(todo["rows"], su=False), dst_env=load.env, timeout=timeout,
                                      through=lambda out: itertools.chain([head], iter(lambda: out.read(1 << 20), b"")))
        load.run(head, todo["rest"], True)
        load.run(head, todo["views"], False)
        load.run(head, todo["events"], True)
        if then:
            with load.lent():
                p.run(load.psql("psql", "-v", "ON_ERROR_STOP=1"), input=then, timeout=600, env=load.env)
    return digest, size


LISTS = ("search_path", "temp_tablespaces", "local_preload_libraries", "session_preload_libraries", "shared_preload_libraries", "unix_socket_directories")


def settings(S, p, svc: dict, db: str, new: str, into: dict) -> str:
    """What `db` of the engine `svc` is set to, and a role in it, what is said of it and who else may use it, as statements for a database called `new` of the
    engine `into`: a dump that is put into a database there is leaves all that out. A role that is not there any more keeps nothing. A list is written again
    name by name: what PostgreSQL keeps of one is the app's word for word, and a name in it may hold a semicolon."""
    there = set(json.loads(S._exec(p, into, "SELECT json_agg(rolname) FROM pg_roles")))
    of = f"FROM pg_database d WHERE d.datname = {pgrights.lit(db)}"
    said, rights = json.loads(S._exec(p, svc, f"""SELECT json_build_array(shobj_description(d.oid, 'pg_database'), (SELECT coalesce(json_agg(json_build_array(
        pg_get_userbyid(a.grantee), a.privilege_type, a.is_grantable)), '[]') FROM aclexplode(d.datacl) a WHERE a.grantee NOT IN (0, d.datdba))) {of}"""))
    out = [f"COMMENT ON DATABASE {_name(new)} IS {pgrights.lit(said)};"] if said else []
    out += [f"GRANT {what} ON DATABASE {_name(new)} TO {_name(who)}{' WITH GRANT OPTION' if on else ''};" for who, what, on in rights
            if who in there and not re.match(pgrights.NAMES, who)]
    for role, conf in json.loads(S._exec(p, svc, "SELECT coalesce(json_agg(json_build_array(pg_get_userbyid(nullif(setrole, 0)), setconfig) ORDER BY setrole), '[]') "
                                                 f"FROM pg_db_role_setting WHERE setdatabase = (SELECT d.oid {of})")):
        if role and role not in there:
            continue
        for name, value in (x.split("=", 1) for x in conf):
            if re.fullmatch(r"[A-Za-z_][\w$]*(?:\.[A-Za-z_][\w$]*)*", name):
                names = [a.replace('""', '"') if a or not b else b for a, b in re.findall(r'"((?:[^"]|"")*)"|([^,\s"]+)', value)]
                value = ", ".join(map(pgrights.lit, names)) if name in LISTS else pgrights.lit(value)
                out.append(f"ALTER {f'ROLE {_name(role)} IN ' if role else ''}DATABASE {_name(new)} SET {_name(name)} TO {value};")
    return "\n".join(out)


# --------------------------------------------------------------------------------------------------------------------- a dump that is SQL
_ID = rb'(?:[a-z_][a-z0-9_]*|"(?:[^"\n]|"")+")'
SETTING = re.compile(rb"SET [a-z_.]+ = [^;\n]*;\n|SELECT pg_catalog\.set_config\('search_path', '[^'\n]*', false\);\n|\\restrict [A-Za-z0-9]+\n")
SCHEMA = re.compile(rb"CREATE SCHEMA (" + _ID + rb");\n")
OPENING = re.compile(rb"ALTER SCHEMA " + _ID + rb" OWNER TO " + _ID + rb";\n|CREATE EXTENSION IF NOT EXISTS " + _ID + rb" WITH SCHEMA " + _ID +
                     rb";\n|COMMENT ON EXTENSION " + _ID + rb" IS '(?:[^'\n]|'')*';\n|--[^\n]*\n|\n")
SAID = re.compile(rb"COMMENT ON SCHEMA " + _ID + rb" IS '(?:[^']|'')*';\n")


def opening(out) -> tuple[list[bytes], list[bytes], bytes]:
    """(what the superuser says first, what every session says first, the first line that is neither) of a script by pg_dump: settings, schemas and
    extensions come before anything the app could have written. What it says about a schema is its own, over as many lines as it likes: not the superuser's."""
    first, settings, later = [], [], []
    for line in iter(out.readline, b""):
        if line.startswith(b"COMMENT ON SCHEMA "):
            while not SAID.fullmatch(line) and len(line) < 1 << 16 and (more := out.readline()):
                line += more
            if not SAID.fullmatch(line):
                return first, settings, b"".join(later) + line
            later.append(line)
        elif SETTING.fullmatch(line):
            settings.append(line)
        elif SCHEMA.fullmatch(line) or OPENING.fullmatch(line):
            first.append(line)
        else:
            return first, settings, b"".join(later) + line
    return first, settings, b"".join(later)


def own(S, p, svc: dict, db: str, src: list[str], role: str, then: str, timeout: int = 1800) -> int:
    """The same script, without owners and rights, for a database that `role` is to own entirely: it makes all of it itself, in one transaction, `then` at
    the end. The superuser makes the schemas, for the role, and the extensions."""
    with _started(S, src, None) as a:
        first, settings, line = opening(a.stdout)
        S._exec(p, svc, _said([*settings, *(SCHEMA.sub(b"CREATE SCHEMA IF NOT EXISTS \\1 AUTHORIZATION " + _name(role).encode() + b";\n", ln) for ln in first)]), db=db)
        _, n, _ = S._pipe(a, ["docker", "exec", "-i", svc["container"], "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "--single-transaction", "-U", role, "-d", db],
                          timeout=timeout, through=lambda out: itertools.chain([b"".join(settings) + line], iter(lambda: out.read(1 << 20), b""), [then.encode()]))
    return n


def _said(lines: list[bytes]) -> str:
    """For the superuser's own session, which takes no word to psql itself."""
    return b"".join(ln for ln in lines if not ln.startswith(b"\\")).decode()


class Tee:
    """A stream that knows the sum and the size of what was read of it."""

    def __init__(self, out):
        self.out, self.sum, self.size = out, hashlib.sha256(), 0

    def _seen(self, got: bytes) -> bytes:
        self.sum.update(got)
        self.size += len(got)
        return got

    def read(self, n: int) -> bytes:
        return self._seen(self.out.read(n))

    def readline(self) -> bytes:
        return self._seen(self.out.readline())


# what the superuser would have had to make: a thing of its own, or a right somebody gave on
NOT_ITS = re.compile(r"must be able to SET ROLE|must be (?:a )?(?:owner|member|superuser)|permission denied")


def script(S, p, svc: dict, db: str, src: list[str], owners: list[str], src_env: dict | None = None, timeout: int = 7200) -> tuple[str, int, list[str]]:
    """A dump that is SQL, in the database `db` there is. In a script nobody can tell the superuser's things from what looks like them, so what a superuser
    owned belongs to the database's owner afterwards, and is named: (sum, size, what was not made as it was)."""
    owner = S._exec(p, svc, f"SELECT r.rolname FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba WHERE d.datname = {pgrights.lit(db)} AND NOT r.rolsuper").strip()
    if not owner:                  # a person's own database: no app was ever let into it by the platform
        digest, size, _ = S._pipe(src, ["docker", "exec", "-i", svc["container"], "psql", "-X", "-q", "-o", "/dev/null", "-U", "postgres", "-v", "ON_ERROR_STOP=1",
                                        "-d", db], src_env=src_env, timeout=timeout)
        return digest, size, []
    with pgrights.role(S, p, svc, db, pgrights.LOAD) as who, _started(S, src, src_env) as a:
        load, seen = Load(S, p, svc, db, who), Tee(a.stdout)             # no list: nothing of it is a file
        first, settings, line = opening(seen)
        load.su(_said([*settings, *first]))
        load.owners = sorted({owner} | set(owners) & set(json.loads(S._exec(p, svc, "SELECT json_agg(rolname) FROM pg_roles WHERE NOT rolsuper AND rolname !~ '^pg_'"))))
        with load.lent():
            _, _, said = S._pipe(a, load.psql("sh", "-c", 'set -o pipefail; psql "$@" 2>&1 > /dev/null | { head -c 65536; cat > /dev/null; }', "sh"), dst_env=load.env,
                                 timeout=timeout, through=lambda _: itertools.chain([b"".join(settings) + line], iter(lambda: seen.read(1 << 20), b"")))
            errors = [ln.split("ERROR:", 1)[1].strip() for ln in said.decode(errors="replace").splitlines() if "ERROR:" in ln]
        load.su(f"REASSIGN OWNED BY {_name(load.name)} TO {_name(owner)};")
    if other := [e for e in errors if not NOT_ITS.search(e)]:
        raise S.ServiceError(f"stream failed: psql: {' | '.join(other[:3])}"[:300])
    return seen.sum.hexdigest(), seen.size, errors
