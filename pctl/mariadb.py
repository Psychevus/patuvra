"""MariaDB as a managed service (docs/services.md, "MariaDB"): what of a service depends on this engine, and nothing else. services.py calls it
wherever it calls its own code for PostgreSQL, and hands itself over as `S`.

* Its files are in /data/db and its sort files in /data/tmp, on the volume: a tmpfs would count against the memory the engine may have.
* The platform speaks to it as root over the socket inside its container, where no app comes; root has no login over the network. Whatever a
  statement names of a password is what the server itself keeps of it (native), so none stands in a log, a process list or the binary log.
* root asks for names, never for what is in an app's database: a view may call a function with the rights of whoever looks, and the server calls it
  for the columns, the size or the definition of the view as well. That is asked, and dumped, by a login made for it (`reading`, R15-99).
* An app's login may do anything in its own databases and knows of no other. MariaDB has no owner of a database: who holds all rights to it is
  taken for that, and a database that nobody or another login holds is bound to no app.
* A dump is SQL, and says of each part where it begins. Its digest is taken part by part while it goes into the repository; a restored copy is
  dumped again by the same program and compared part by part, so what is proven is the content: rows, definitions, routines, triggers.
  One thing that program cannot do: a FLOAT is written with six digits. The columns are named in the backup's record, by each drill and by each
  restore. A base backup (binlog.py) holds them as they are."""
from __future__ import annotations

import contextlib
import hashlib
import os
import re
import secrets
import subprocess
import time

import making
import pgrights
import schemaproof

DATA, TMP, RUN_DIR, SOCK = "/data/db", "/data/tmp", "/run/mysqld", "/run/mysqld/mysqld.sock"
OWN = ("root", "mariadb.sys", "paas-backup", "PUBLIC")
OWN_DATABASES = ("information_schema", "mysql", "performance_schema", "sys")
FILLING = "paas: being filled"           # the comment of a database whose copy is not whole
PACKET = "1G"                            # of the platform's own dumps and loads: a row may be as large as the engine let it be, twice over in hex
_NAME = re.compile(r"[a-z][a-z0-9_]{0,62}")


# --------------------------------------------------------------------------- pure helpers
def settings(memory_mb: int) -> dict[str, str]:
    """The engine's sizes from the service's memory. Measured on 12.3.4 at 128 MB: 134 MB at most, with 400,000 rows written, joins and
    a dump of 312 MB. The defaults of a server (128 MB for keys, as much for Aria) are killed there."""
    pool = memory_mb * (35 if memory_mb <= 1024 else 50 if memory_mb <= 2048 else 60) // 100
    small = max(4, memory_mb // 32)
    return {"innodb-buffer-pool-size": f"{pool}M", "key-buffer-size": "4M", "aria-pagecache-buffer-size": "8M", "innodb-log-buffer-size": "4M",
            "innodb-log-file-size": f"{min(512, max(64, memory_mb // 4))}M", "max-connections": str(max(20, min(400, memory_mb // 4))),
            "tmp-memory-table-size": f"{small}M", "max-heap-table-size": f"{small}M", "table-open-cache": "256" if memory_mb <= 1024 else "2000",
            "thread-cache-size": "8", "performance-schema": "OFF", "max-allowed-packet": "64M", "character-set-server": "utf8mb4",
            # an open transaction must never hold its locks and its old rows for ever
            "idle-transaction-timeout": "600", "skip-name-resolve": "ON"}


def connections(memory_mb: int) -> int:
    """What one app's login may open: half of what there is."""
    return max(5, int(settings(memory_mb)["max-connections"]) // 2)


def server_args(memory_mb: int, **more: str) -> list[str]:
    return ["--no-defaults", f"--datadir={DATA}", f"--tmpdir={TMP}", f"--socket={SOCK}", f"--pid-file={RUN_DIR}/mysqld.pid",
            *(f"--{k.replace('_', '-')}={v}" for k, v in {**settings(memory_mb), **more}.items())]


def native(password: str) -> str:
    """What the server keeps of a password (mysql_native_password, which every client speaks)."""
    return "*" + hashlib.sha1(hashlib.sha1(password.encode(), usedforsecurity=False).digest(), usedforsecurity=False).hexdigest().upper()


def lit(text: str) -> str:
    return "'" + text.replace("\\", "\\\\").replace("'", "''") + "'"


def ident(name: str) -> str:
    return "`" + name.replace("`", "``") + "`"


def pattern(db: str) -> str:
    """A database in a GRANT: `_` and `%` are wildcards there, and `shop_production` would open `shopxproduction` too."""
    return re.sub(r"([_%\\])", r"\\\1", db)


def checked(name: str) -> str:
    if not _NAME.fullmatch(name):
        raise ValueError(f"invalid identifier {name!r}")
    return name


def url(ip: str, role: str, password: str, database: str) -> str:
    return f"mysql://{role}:{password}@{ip}:3306/{database}"


# --------------------------------------------------------------------------- the engine
def sql(p, container: str, text: str, db: str = "", timeout: int = 60, raw: bool = False, by: "Reader | None" = None) -> str:
    """As root (or `by` another), over the socket. Columns are parted by a tab; a tab or a line's end inside one comes as \\t and \\n, unless `raw`."""
    who, env = (client(container, by.name, "-e", "MYSQL_PWD"), {"env": by.env}) if by else (client(container), {})
    return p.run([*who, *(["--raw"] if raw else []), *([f"--database={db}"] if db else [])], input=text, timeout=timeout, **env).stdout


def client(container: str, user: str = "root", *flags: str) -> list[str]:
    return ["docker", "exec", "-i", *flags, container, "mariadb", "--no-defaults", f"--socket={SOCK}", f"--user={user}", "--batch",
            "--skip-column-names", "--comments", "--default-character-set=utf8mb4", f"--max-allowed-packet={PACKET}"]      # or a routine loses its comments


def rows(p, container: str, text: str, db: str = "", timeout: int = 60, by: "Reader | None" = None) -> list[list[str]]:
    return [ln.split("\t") for ln in sql(p, container, text, db, timeout, by=by).split("\n") if ln]


class Reader:
    """A login that may read one database (and the others of the same app, which a view may name) and nothing else."""

    def __init__(self, p, container: str, name: str, word: str):
        self.p, self.container, self.name, self.env = p, container, name, {**os.environ, "MYSQL_PWD": word}

    def rows(self, text: str, db: str = "", timeout: int = 60) -> list[list[str]]:
        return rows(self.p, self.container, text, db, timeout, by=self)

    def dump(self, *more: str) -> list[str]:
        """The command that writes a dump; it wants `env`."""
        return ["docker", "exec", "-e", "MYSQL_PWD", self.container, "mariadb-dump", "--no-defaults", f"--socket={SOCK}", f"--user={self.name}", "--single-transaction",
                "--quick", "--routines", "--triggers", "--hex-blob", "--default-character-set=utf8mb4", "--skip-dump-date", f"--max-allowed-packet={PACKET}", *more]

    def whole(self, db: str) -> list[str]:
        """The command whose output is a database: its events and the past of its versioned tables too, and what it is called."""
        return self.dump("--events", "--dump-history", "--databases", "--", db)


READS = "SELECT, SHOW VIEW, TRIGGER, EVENT, EXECUTE, SHOW CREATE ROUTINE"
# who puts a backup back: in the one database, and each view, trigger and routine under the login it ran with. Making a view can call what its app wrote: as
# someone who reads every database (a person's view may name another app's) and so may write in none. A function can neither make anything nor become
# another login, whatever that login may do
FILLS, SHOWS = ("ALL PRIVILEGES", "SET USER"), ("SELECT, SHOW VIEW, CREATE VIEW, DROP", "SET USER, SELECT, SHOW VIEW, EXECUTE")


@contextlib.contextmanager
def momentary(p, container: str, db: str, rights: str = READS, everywhere: str = ""):
    """A login for one piece of work in `db`, known at the socket alone and gone afterwards; none of this is in the binary log. `everywhere`: what it may
    besides, in every database."""
    for r in rows(p, container, f"SELECT User FROM mysql.user WHERE User REGEXP {lit(pgrights.NAMES)} AND User NOT IN (SELECT USER FROM information_schema.PROCESSLIST);"):
        if pgrights.left(r[0]):                                # of a run that was killed
            sql(p, container, f"SET SESSION sql_log_bin = 0; DROP USER IF EXISTS {lit(r[0])}@localhost;")
    name, word = pgrights.name(pgrights.READ), secrets.token_hex(24)
    same = rows(p, container, "SELECT DISTINCT HEX(b.Db) FROM mysql.db a JOIN mysql.db b ON b.User = a.User AND b.Host = a.Host AND b.Drop_priv = 'Y' "
                              f"WHERE a.Db IN ({lit(pattern(db))}, {lit(db)}) AND a.Drop_priv = 'Y' AND a.User <> '';")
    also = sorted({bytes.fromhex(r[0]).decode() for r in same} - {db, pattern(db)})
    sql(p, container, "\n".join([
        "SET SESSION sql_log_bin = 0;", f"CREATE USER {lit(name)}@localhost IDENTIFIED VIA mysql_native_password USING {lit(native(word))};",
        f"GRANT {rights} ON {ident(pattern(db))}.* TO {lit(name)}@localhost;",
        *(f"GRANT SELECT, SHOW VIEW, EXECUTE ON {ident(x)}.* TO {lit(name)}@localhost;" for x in also),
        *([f"GRANT {everywhere} ON *.* TO {lit(name)}@localhost;"] if everywhere else [])]))
    try:
        yield Reader(p, container, name, word)
    finally:
        with contextlib.suppress(p.PctlError, subprocess.SubprocessError):          # a leftover: see above
            sql(p, container, f"SET SESSION sql_log_bin = 0; KILL USER {lit(name)}@localhost; DROP USER {lit(name)}@localhost;")


INIT = f"""set -e; umask 077; mkdir {DATA} {TMP}
mariadb-install-db --no-defaults --datadir={DATA} --skip-test-db --auth-root-authentication-method=normal --skip-name-resolve > /tmp/out 2>&1 || {{ tail -n 5 /tmp/out >&2; exit 1; }}
{{ cat; echo "USE mysql;"; mariadb-tzinfo-to-sql --skip-write-binlog /usr/share/zoneinfo 2>/dev/null; }} > /tmp/first.sql
mariadbd --no-defaults --datadir={DATA} --tmpdir={TMP} --bootstrap --skip-grant-tables --max-allowed-packet=64M < /tmp/first.sql > /tmp/out 2>&1 || {{ tail -n 5 /tmp/out >&2; exit 1; }}
! grep -E "^ERROR|\\[ERROR\\]" /tmp/out >&2"""


def accounts(admin: str) -> str:
    """root at its socket, and the one that takes the base backups, from a container beside the engine's that shares its network."""
    own = ", ".join(lit(a) for a in OWN[:2])
    return "\n".join([
        "FLUSH PRIVILEGES;",
        f"DELETE FROM mysql.global_priv WHERE NOT (User IN ({own}) AND Host = 'localhost');", "DELETE FROM mysql.proxies_priv;", "FLUSH PRIVILEGES;",
        f"CREATE USER 'paas-backup'@'127.0.0.1' IDENTIFIED VIA mysql_native_password USING {lit(native(admin))};",
        "GRANT RELOAD, PROCESS, LOCK TABLES, BINLOG MONITOR, REPLICATION SLAVE ADMIN, REPLICA MONITOR ON *.* TO 'paas-backup'@'127.0.0.1';", ""])


def init(p, svc: dict, step: list[str], admin: str) -> None:
    """An empty volume, owned by the engine's uid: `step` is the `docker run` that writes it (services.init_data)."""
    p.run([*step, "-v", f"{svc['volume']}:/data", "--entrypoint", "bash", svc["image"], "-c", INIT], input=accounts(admin), timeout=600)


def engine_flags(uid: int) -> list[str]:
    """/var/lib/mysql, which the image declares and nobody uses here, is nothing: else Docker makes a volume for it with every new container, and it stays."""
    return ["--tmpfs", f"{RUN_DIR}:uid={uid},gid={uid},mode=0700", "--tmpfs", "/var/lib/mysql:ro,size=4k,mode=0", "-e", "TZ=UTC", "-e", "MALLOC_ARENA_MAX=2"]


HEALTHY = f"mariadb-admin --no-defaults --socket={SOCK} --user=root --connect-timeout=5 --silent ping"


def run_args(svc: dict, base: list[str], uid: int, memory_mb: int, mounts: list[str], more: dict[str, str]) -> list[str]:
    return [*base, *mounts, *engine_flags(uid), "--tmpfs", "/tmp", "--health-cmd", HEALTHY, "--health-interval", "10s", *making.SOON, "--health-retries", "6",
            "--entrypoint", "mariadbd", svc["image"], *server_args(memory_mb, **{"event_scheduler": "ON", **more})]


def isolated(svc: dict, base: list[str], volume: str, uid: int, memory_mb: int, *mounts: str) -> list[str]:
    """An engine nobody reaches, on a volume of its own: a drill's, a restore's (`base` gives it a /tmp). What the data says is to run by the clock
    does not."""
    return [*base, "-v", f"{volume}:/data", *mounts, *engine_flags(uid), "--entrypoint", "mariadbd", svc["image"],
            *server_args(memory_mb, skip_networking="ON", event_scheduler="OFF"), f"--max-allowed-packet={PACKET}"]


def ready(p, container: str, wait: int = 120) -> None:
    """It answers; or the last thing it said."""
    end = time.time() + wait
    while p.run([*client(container), "-e", "SELECT 1"], check=False, timeout=30).returncode != 0:
        if time.time() > end or p.run(["docker", "inspect", "-f", "{{.State.Running}}", container], check=False).stdout.strip() != "true":
            log = p.run(["docker", "logs", "--tail", "40", container], check=False)
            said = [ln for ln in f"{log.stdout or ''}\n{log.stderr or ''}".splitlines() if "[ERROR]" in ln] or (log.stderr or "").splitlines()[-3:]
            raise p.PctlError("the engine did not start: " + " | ".join(said[-3:])[-400:])
        time.sleep(0.5)


def upgraded(p, container: str) -> bool:
    """The system tables of data that an older build of the engine wrote: brought to this one's. Whether there was anything to do."""
    how = ["docker", "exec", container, "mariadb-upgrade", "--no-defaults", f"--socket={SOCK}", "--user=root"]
    if p.run([*how, "--check-if-upgrade-is-needed"], check=False, timeout=60).returncode != 0:
        return False
    # what the server has of its own, as root. The apps' tables are looked at with the rights to one database at a time: checking a view calls it
    p.run([*how, "--upgrade-system-tables"], timeout=3600)
    for db in databases(p, {"container": container}):
        with momentary(p, container, db, "ALL PRIVILEGES") as r:
            got = p.run(["docker", "exec", "-e", "MYSQL_PWD", container, "mariadb-check", "--no-defaults", f"--socket={SOCK}", f"--user={r.name}", "--check-upgrade",
                         "--auto-repair", "--silent", "--databases", "--", db], check=False, timeout=3600, env=r.env)
        if got.returncode != 0:
            p.log("warning", "the tables of a database could not all be brought to this version of the engine", database=db, error=(got.stderr or got.stdout or "").strip()[-300:])
    return True


def version(p, svc: dict) -> str:
    return sql(p, svc["container"], "SELECT VERSION();").strip().split("-")[0]


# --------------------------------------------------------------------------- databases and logins
def databases(p, svc: dict) -> list[str]:
    """Those there are, one that a person made by hand among them; not one that is being filled."""
    got = rows(p, svc["container"], "SELECT SCHEMA_NAME, SCHEMA_COMMENT FROM information_schema.SCHEMATA ORDER BY 1;")
    return [_plain(r[0]) for r in got if r[0] not in OWN_DATABASES and r[1:] != [FILLING]]


def owners(p, svc: dict, db: str) -> list[str] | None:
    """The logins that may do everything in a database, from the server's own table (never from the service's record, which the broker may write);
    None: there is no such database and nobody was promised it."""
    q = (f"SELECT 'd', '' FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = {lit(db)} UNION ALL "
         f"SELECT 'o', User FROM mysql.db WHERE Db IN ({lit(pattern(db))}, {lit(db)}) AND Drop_priv = 'Y' AND Alter_priv = 'Y';")
    got = rows(p, svc["container"], q)
    return sorted({r[1] for r in got if r[0] == "o"}) if got else None


def exists(p, svc: dict, db: str) -> bool:
    return bool(rows(p, svc["container"], f"SELECT 1 FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = {lit(db)} AND SCHEMA_COMMENT <> {lit(FILLING)};"))


def bind(S, p, svc: dict, b: dict, password: str, source: dict | None = None) -> bool:
    """An app's login and its database: made, or brought to what the record says. Whether the database was made now. The right to it is given
    first: a run that is cut off between the two leaves a promise that the next one keeps, and no database that belongs to nobody. `source`: the
    engine that has the database it starts as a copy of, when it is another one (a rehearsal)."""
    db, role, c = checked(b["database"]), checked(b["role"]), svc["container"]
    have = owners(p, svc, db)
    if have is not None and role not in have:
        raise S.ServiceError(f"database {db} in {svc['name']} belongs to {', '.join(have) or 'no app (somebody made it by hand)'}, not to {role}: an app "
                             "binds only databases of its own (give this binding another `database` in paas.toml)")
    fresh = not exists(p, svc, db)
    src = b.get("seed") if fresh else None
    if src and (of := owners(p, source or svc, checked(src))) and S.role_app(role) not in {S.role_app(o) for o in of}:
        raise S.ServiceError(f"seed: {src} in {svc['name']} belongs to {', '.join(of)}, another app (or not to an environment of this one): {role} "
                             "starts only from its own app's databases")
    most = connections(S.mb(p, svc["memory"]))
    sql(p, c, f"CREATE USER IF NOT EXISTS {lit(role)}@'%';\n"
              f"ALTER USER {lit(role)}@'%' IDENTIFIED VIA mysql_native_password USING {lit(native(password))} WITH MAX_USER_CONNECTIONS {most};\n"
              f"GRANT ALL PRIVILEGES ON {ident(pattern(db))}.* TO {lit(role)}@'%';\n")
    if fresh and src:
        got = seed(S, p, source or svc, src, db, role, password, into=c)
        p.log("info", "database seeded", service=svc["name"], database=db, **got)
        if got.get("without"):
            p.log("warning", "views were left out of the copy: they show what its login may not read", service=svc["name"], database=db, views=got["without"][:20])
    elif fresh:
        sql(p, c, f"CREATE DATABASE {ident(db)};")
    return fresh


# where mariadb-dump writes whose rights a view, a trigger or a routine runs with. Never inside a row or a body: these are whole beginnings of a line
_DEFINER = re.compile(rb"^((?:/\*!50003 CREATE\*/ /\*!50017 |/\*!50106 CREATE\*/ /\*!50117 |/\*!50013 |CREATE )DEFINER=)`(?:[^`]|``){0,200}`@`(?:[^`]|``){0,260}`")


def as_own(stream, role: str, src: str, dst: str):
    """A dump whose views, triggers and routines run with the rights of the one who loads it. A view that selects from a selection names the database it was
    in there, although nothing else in a dump does: the copy's names the copy."""
    me, was, now = rb"\g<1>`" + role.encode() + rb"`@`%`", ident(src).encode() + b".", ident(dst).encode() + b"."
    named = re.compile(rb"('(?>[^'\\]|\\.|'')*+')|((?:from|join) \(*+)" + re.escape(was) + rb"|" + re.escape(was) + rb"(?=`(?>[^`]|``)*+`\()|(`(?>[^`]|``)*+`)")
    for line in stream:
        if line.startswith(b"/*!50001 VIEW "):
            line = named.sub(lambda m: m[1] or m[3] or (m[2] or b"") + now, line)
        yield line if line[:1] == b"(" else _DEFINER.sub(me, line, count=1)


def seed(S, p, svc: dict, src: str, dst: str, role: str, password: str, timeout: int = 1800, into: str | None = None) -> dict:
    """A new database filled with a copy of another environment's, by the new environment's own login: what it may not have, the copy cannot give it.
    Events stay out: a preview does not send what production sends by the clock. The database says that it is being filled until all of it is there, and
    one that still says so is made again. `into`: another engine that holds it (a rehearsal's own)."""
    if src == dst and into in (None, svc["container"]):
        raise S.ServiceError("seed: a database cannot be copied into itself")
    c = into or svc["container"]
    if not exists(p, svc, src):
        raise S.ServiceError(f"seed: there is no database {src} in {svc['name']} to copy")
    if exists(p, {**svc, "container": c}, dst):
        raise S.ServiceError(f"seed: {dst} is there already; a seed only fills a new database")
    sql(p, c, f"DROP DATABASE IF EXISTS {ident(dst)}; CREATE DATABASE {ident(dst)} COMMENT {lit(FILLING)};", timeout=300)
    t0, views = time.time(), []
    try:
        with momentary(p, svc["container"], src) as r:
            _, n, _ = S._pipe(r.dump("--skip-events", "--skip-add-locks", "--", src), [*client(c, role, "-e", "MYSQL_PWD"), "--binary-mode", f"--database={dst}"],
                              src_env=r.env, dst_env=(its := S._with(MYSQL_PWD=password)), timeout=timeout,
                              through=lambda out: _pieces(_apart(as_own(out, role, src, dst), views, hashlib.sha256())))
        without = _own_views(p, c, dst, views, role, its)
    except (S.ServiceError, p.PctlError) as e:
        with contextlib.suppress(p.PctlError):                 # the next deploy drops it before it starts again
            sql(p, c, f"DROP DATABASE IF EXISTS {ident(dst)};", timeout=300)
        raise S.ServiceError(f"seed: copying {src} into {dst} failed: {e}") from None
    sql(p, c, f"ALTER DATABASE {ident(dst)} COMMENT '';")
    return {"source": src, "bytes": n, "seconds": round(time.time() - t0, 1), **({"without": without} if without else {})}


def drop_env(p, svc: dict, role: str, dbs: list[str], may) -> list[str]:
    """What a preview's bindings made: its databases, those a cut-off deploy left among them, and its login with the connections it has."""
    c = svc["container"]
    found = {r[0].replace("\\\\", "\\").replace("\\_", "_") for r in rows(p, c, f"SELECT Db FROM mysql.db WHERE User = {lit(checked(role))} AND Drop_priv = 'Y';")}
    gone = [d for d in [*dbs, *sorted(found - set(dbs))] if may(d)]
    if rows(p, c, f"SELECT 1 FROM mysql.user WHERE User = {lit(role)} AND Host = '%';"):
        sql(p, c, f"ALTER USER {lit(role)}@'%' ACCOUNT LOCK; KILL USER {lit(role)}@'%';")
    for d in gone:
        sql(p, c, f"DROP DATABASE IF EXISTS {ident(checked(d))};", timeout=300)
    sql(p, c, f"DROP USER IF EXISTS {lit(role)}@'%';")
    return gone


# --------------------------------------------------------------------------- dumps
_PART = re.compile(rb"^-- (?:(Table structure for table|Temporary table structure for view|Final view structure for view|Sequence structure for|"
                   rb"Dumping data for table) `([^\n]{1,600}?)`?$|(Dumping events|Dumping routines) for database |(Current Database): )")
_KIND = {b"Table structure for table": "table", b"Temporary table structure for view": "view", b"Final view structure for view": "view",
         b"Sequence structure for": "sequence", b"Dumping data for table": "data", b"Dumping events": "events", b"Dumping routines": "routines",
         b"Current Database": "database"}
_ABOUT = (b"-- MariaDB dump ", b"-- Host: ", b"-- Server version")


def _pieces(lines, size: int = 1 << 20):
    """Lines as pieces of about a megabyte: a write for each row is slow."""
    buf, n = [], 0
    for ln in lines:
        buf.append(ln)
        n += len(ln)
        if n >= size:
            yield b"".join(buf)
            buf, n = [], 0
    if buf:
        yield b"".join(buf)


class Reading:
    """A dump as it goes past: a digest of each part and the rows of each table. The parts are named by the comments mariadb-dump writes; the
    line's end in a value or a name is written \\n there. A routine whose body holds such a comment gives its rest another name, in both dumps alike."""

    def __init__(self) -> None:
        self.parts: dict[str, object] = {}
        self.rows: dict[str, int] = {}
        self.program = ""

    def through(self, stream):
        yield from _pieces(self._lines(stream))

    def _lines(self, stream):
        part, table, head = "head", None, True
        h = self.parts.setdefault(part, hashlib.sha256())
        for line in stream:
            if table is not None and line[:1] == b"(":
                self.rows[table] += 1
                h.update(line)
            elif head and line.startswith(_ABOUT):             # the program's and the server's version, and where: not what is in it
                if line.startswith(_ABOUT[0]):
                    self.program = line[len(_ABOUT[0]):].decode(errors="replace").split(",")[0].strip()
            else:
                if line[:3] == b"-- " and (m := _PART.match(line)):
                    head, name = False, (m[2] or b"").decode(errors="replace").replace("``", "`")
                    kind = _KIND[m[1] or m[3] or m[4]]
                    part, table = f"{kind} {name}".strip(), name if kind == "data" else None
                    h = self.parts.setdefault(part, hashlib.sha256())
                    if table is not None:
                        self.rows.setdefault(table, 0)
                h.update(line)
            yield line

    def digests(self) -> dict[str, str]:
        return {k: h.hexdigest()[:24] for k, h in self.parts.items()}


def _file(db: str) -> str:
    """A database may be called anything, "../x" as well, and in an export this is a file's name."""
    name = re.sub(r"[^\w.-]|^\.", lambda c: "".join(f"%{b:02X}" for b in c[0].encode()), db)
    return f"{name} (database).sql" if name == "users" else f"{name}.sql"


FLOATS = ("SELECT CONCAT(TABLE_NAME, '.', COLUMN_NAME) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = {db} AND DATA_TYPE = 'float' ORDER BY 1 LIMIT 50;")


def users(p, container: str) -> dict[str, list[str]]:
    """Every login and role that is not the engine's or the platform's own: the statements that make it, and those that give it its rights."""
    out = {}
    for name, host, is_role in rows(p, container, "SELECT User, Host, is_role FROM mysql.user ORDER BY 1, 2;"):
        if name in OWN and (name != "PUBLIC") or re.match(pgrights.NAMES, name):
            continue
        who = ident(name) if is_role == "Y" or name == "PUBLIC" else f"{lit(name)}@{lit(host)}"
        try:
            rights = [ln for ln in sql(p, container, f"SHOW GRANTS FOR {'PUBLIC' if name == 'PUBLIC' else who};", raw=True).splitlines() if ln]
        except p.PctlError:
            if name == "PUBLIC":
                continue
            raise
        make = [] if name == "PUBLIC" else [f"CREATE OR REPLACE ROLE {who}"] if is_role == "Y" else \
            [re.sub(r"^CREATE USER ", "CREATE OR REPLACE USER ", sql(p, container, f"SHOW CREATE USER {who};", raw=True).strip())]
        if make or rights:
            out[f"{name}@{host}" if host else name] = [*make, *rights]
    return out


def users_sql(got: dict[str, list[str]]) -> str:
    """Those that make them first: a role is given to somebody who has to be there."""
    first = [s for v in got.values() for s in v if s.startswith("CREATE OR REPLACE ")]
    return "\n".join(f"{s};" for s in [*first, *(s for v in got.values() for s in v if not s.startswith("CREATE OR REPLACE "))]) + "\n"


def marks(got: dict[str, list[str]]) -> dict[str, str]:
    """In what order the server lists the rights of a login is no difference."""
    return {k: hashlib.sha256("\n".join(sorted(v)).encode()).hexdigest()[:24] for k, v in got.items()}


def dump(S, p, ctx, name: str, svc: dict, env: dict) -> tuple[list[dict], dict, dict]:
    """Every database and the logins, into the repository `env` names: (the items of the backup's record, the databases that failed, what else the
    record says)."""
    items, failed = [], {}
    who = users(p, svc["container"])
    out = S._restic(p, ctx, ["backup", "--stdin", "--stdin-filename", f"services/{name}/users.sql", "--tag", f"svc:{name}", "--json"], input=users_sql(who), env=env)
    for db in S.databases_of(p, svc)[0]:
        try:
            items.append(_dump_db(S, p, svc, name, db, env))
        except Exception as e:  # noqa: BLE001 - the others are dumped; the failure is raised by the caller, by name
            failed[db] = p.redact(str(e) or type(e).__name__)[-300:]
    return items, failed, {"roles_snapshot": S._snapshot_id(out.stdout), "roles_fingerprint": {"roles": marks(who)}}


def _dump_db(S, p, svc: dict, name: str, db: str, env: dict) -> dict:
    dst = ["restic", "backup", "--stdin", "--stdin-filename", f"services/{name}/{_file(db)}", "--tag", f"svc:{name}", "--tag", f"db:{db}", "--json"]
    with momentary(p, svc["container"], db) as r:
        rounded = [x[0] for x in r.rows(FLOATS.format(db=lit(db)))]
        for last in (False, True):
            at, seen = p.iso(), Reading()
            try:
                digest, size, out = S._pipe(r.whole(db), dst, src_env=r.env, dst_env=env, through=seen.through)
                break
            except S.ServiceError as e:         # a migration changed a table between its definition and its rows: the next try sees the new one
                if last or not re.search(r"definition has changed|doesn't exist|\((?:1412|1146)\)", str(e)):
                    raise
    return {"database": db, "at": at, "bytes": size, "snapshot": S._snapshot_id(out), "tables": seen.rows, "sha256": digest, "fingerprint": {"parts": seen.digests()},
            "fingerprint_def": {"program": seen.program}, "consistent": True, "format": "mariadb", **({"rounded": rounded} if rounded else {})}


def compare(it: dict, got: Reading) -> dict:
    """A dump of what was restored against the one that was made of the original. What another version of the program writes in another way is no
    difference of the data: the rows have to be the same, and a definition that is not cannot be compared."""
    want, have = it["fingerprint"]["parts"], got.digests()
    other = (it.get("fingerprint_def") or {}).get("program") != got.program
    lost = sorted(t for t in it["tables"] if t not in got.rows)
    diff = [k for k in want if have.get(k) != want[k]]
    data = sorted(k[5:] for k in diff if k.startswith("data ") and k[5:] in got.rows)
    more = sorted(set(got.rows) - set(it["tables"]))
    rest = sorted({k for k in (*diff, *(set(have) - set(want))) if not k.startswith("data ")})
    counted = [t for t in data if got.rows[t] == it["tables"][t]]
    chk = {"tables": len(it["tables"]), "content_identical": not lost and not data, "schema_identical": not rest and not more,
           "rows_restored": sum(got.rows.values()), **({"missing_tables": lost[:10]} if lost else {}), **({"unexpected_tables": more[:10]} if more else {})}
    if other and (rest or data):
        chk.update(content_identical=not lost and data == counted, not_comparable_sections=[*(["rows"] if data else []), *rest][:10],
                   note=f"the backup was written by mariadb-dump {(it.get('fingerprint_def') or {}).get('program') or '?'}, this one by {got.program}",
                   schema_identical=False)
        data = [t for t in data if t not in counted]
        rest = []
    return {**chk, **({"different_tables": data[:10]} if data else {}), **({"different_schema_sections": rest[:10]} if rest else {})}


def load(S, p, ctx, svc: dict, man: dict, tag: str, env: dict) -> list[dict]:
    """Puts a backup into the empty engine `tag`, dumps what is there and compares it with what was recorded of the original: one check for each
    database, then the logins. The drill and `service restore` are this same function."""
    name, checks, views, told = svc["name"], [], {}, {}
    who = S._restic(p, ctx, ["dump", man.get("roles_snapshot") or "latest", f"/services/{name}/users.sql"], env=env).stdout
    p.run([*client(tag), "--force"], input=who, check=False)       # a right to one table waits for the table: once more below
    for step in (_fill, _views, _held):                             # a view may be of another database: the tables of all of them come first
        for it in man["items"]:
            db = it["database"]
            if db in told:
                continue
            try:
                if said := step(S, p, svc, it, tag, env, views):
                    told[db] = said
            except Exception as e:  # noqa: BLE001 - one database that cannot be put back does not hide what the others hold
                told[db] = {"database": db, "error": f"{type(e).__name__}: {p.redact(str(e))[:300]}", "ok": False}
    checks += [told[it["database"]] for it in man["items"]]
    p.run([*client(tag), "--force"], input=who, check=False)
    if want := (man.get("roles_fingerprint") or {}).get("roles"):
        got = marks(users(p, tag))
        lost, diff = sorted(set(want) - set(got)), sorted(r for r in want if r in got and got[r] != want[r])
        checks.append({"check": "roles", "roles": len(want), "identical": not lost and not diff, "different": ["roles"] if lost or diff else [],
                       **({"missing_roles": lost[:10]} if lost else {}), **({"different_roles": diff[:10]} if diff else {}), "ok": not lost and not diff})
    for c in checks:                                                # once the logins have their rights again
        if c.get("database") and "error" not in c and (app := access(S, p, ctx, svc, tag, c["database"])):
            c["app"] = app
            c["ok"] = bool(c["ok"] and app["ok"])
    return checks


def _apart(stream, views: list[bytes], h):
    """A dump without what makes its views, which mariadb-dump writes last; that is in `views` afterwards, after the settings it begins with."""
    head, last = True, False
    for line in stream:
        h.update(line)
        head, last = head and not (line[:3] == b"-- " and _PART.match(line)), last or line.startswith(b"-- Final view structure for view ")
        if head or last:
            views.append(line)
        if not last:
            yield line


def _fill(S, p, svc: dict, it: dict, tag: str, env: dict, views: dict) -> dict | None:
    db, h, kept = it["database"], hashlib.sha256(), []
    with momentary(p, tag, db, *FILLS) as r:
        S._pipe(["restic", "dump", it["snapshot"] or "latest", f"/services/{svc['name']}/{_file(db)}"], [*client(tag, r.name, "-e", "MYSQL_PWD"), "--binary-mode"],
                src_env=env, dst_env=r.env, through=lambda out: _pieces(_apart(out, kept, h)))
    if not it.get("unrecorded") and h.hexdigest() != it["sha256"]:
        return {"database": db, "check": "dump integrity", "ok": False}
    views[db] = kept
    return None


def _named(views: list[bytes]) -> list[str]:
    return [m[1].decode(errors="replace").replace("``", "`") for ln in views if (m := re.match(rb"/\*!50001 VIEW `((?:[^`]|``)+)` AS ", ln))]


def _make(p, c: str, db: str, views: list[bytes], user: str, env: dict, *flags: str):
    return p.run([*client(c, user, "-e", "MYSQL_PWD"), "--binary-mode", *flags, f"--database={db}"], input=b"".join(views), binary=True, timeout=1800, env=env, check=not flags)


def _views(S, p, svc: dict, it: dict, tag: str, env: dict, views: dict) -> None:
    if _named(views[db := it["database"]]):
        with momentary(p, tag, db, *SHOWS) as r:
            _make(p, tag, db, views[db], r.name, r.env)


def _own_views(p, c: str, db: str, views: list[bytes], role: str, env: dict) -> list[str]:
    """Makes the views of a copy as its own login; the names of those it may not have. A person's view of what another app keeps is none of a preview's."""
    if not (names := _named(views)):
        return []
    r = _make(p, c, db, views, role, env, "--force")
    said = re.findall(r"^ERROR (\d+)[^\n]*", err := r.stderr.decode(errors="replace"), re.M)
    if (said or r.returncode) and not {"1142", "1143", "1370"} & set(said):              # denied: the table, a column, a function
        raise p.PctlError(f"its views could not be made: {p.redact(err).strip()[-300:]}")
    there = {x[0] for x in rows(p, c, f"SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = {lit(db)};")} if said else set(names)
    return [n for n in names if n not in there]


def _held(S, p, svc: dict, it: dict, tag: str, env: dict, views: dict) -> dict:
    db, again = it["database"], Reading()
    with momentary(p, tag, db) as r:
        for _ in again.through(_stdout(p, r.whole(db), r.env)):
            pass
    if it.get("unrecorded"):            # known by its snapshot alone (hostrestore._last_dumps): restic has compared its bytes
        return {"database": db, "proof": "read", "tables": len(again.rows), "rows_restored": sum(again.rows.values()), "ok": True}
    chk = {"database": db, "proof": "content", **compare(it, again), **({"rounded": it["rounded"]} if it.get("rounded") else {})}
    return schemaproof.verdict(chk, chk["content_identical"])


def _stdout(p, cmd: list[str], env: dict):
    """The lines a command writes, while it writes them; its error when it ends with one."""
    import tempfile
    with tempfile.TemporaryFile() as err, subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=err, env=env) as r:
        yield from r.stdout
        if r.wait() != 0:
            err.seek(0)
            raise p.PctlError(f"{cmd[5]} ended with {r.returncode}: {err.read(4000).decode(errors='replace').strip()[-300:]}")


def access(S, p, ctx, svc: dict, tag: str, db: str) -> dict | None:
    """The bound app's login in the restored copy, with the password it has: it reads every table and view it may, then the checks its app declared,
    in a transaction that can change nothing (services._app_access)."""
    info = (svc.get("databases") or {}).get(db) or {}
    role = info.get("role")
    cred = S.secret_dir(ctx) / svc["name"] / "roles" / f"{role}.age" if role else None
    if not role or not cred.exists():
        return None
    pw = S._open(p, ctx, cred).strip()
    env, base = S._with(MYSQL_PWD=pw), [*client(tag, role, "-e", "MYSQL_PWD"), f"--database={db}"]
    names = "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() ORDER BY 1;"
    r, resynced = p.run(base, input=names, check=False, timeout=600, env=env), False
    if r.returncode != 0 and "Access denied" in (r.stderr or ""):          # its password changed since: what every deploy does is done here
        sql(p, tag, f"ALTER USER {lit(checked(role))}@'%' IDENTIFIED VIA mysql_native_password USING {lit(native(pw))};")
        r, resynced = p.run(base, input=names, check=False, timeout=600, env=env), True
    if r.returncode != 0:
        return {"role": role, "ok": False, "login": False, "credentials_resynced": resynced, "error": (r.stderr or "").strip()[-200:]}
    tables = [_plain(t) for t in r.stdout.split("\n") if t]
    read = p.run([*base, "--force"], input="".join(f"SELECT 'read' FROM (SELECT 1 FROM {ident(t)} LIMIT 1) x RIGHT JOIN (SELECT 1) y ON TRUE;\n" for t in tables), check=False,
                 timeout=600, env=env) if tables else None
    n = read.stdout.count("read\n") if read else 0
    res = {"role": role, "login": True, "credentials_resynced": resynced, "readable_tables": len(tables), "read_every_table": n == len(tables), "checks": [],
           **({"error": (read.stderr or "").strip()[-200:]} if read and n != len(tables) else {})}
    for check in info.get("checks") or []:
        c = p.run(base, input=f"START TRANSACTION READ ONLY;\nSELECT ({check}) IS TRUE;\nCOMMIT;\n", check=False, timeout=300, env=env)
        val = c.stdout.strip().split("\n")[-1] if c.returncode == 0 else None
        res["checks"].append({"sql": check, "ok": val == "1", "result": val or (c.stderr or "").strip()[-160:]})
    if resynced:
        res["note"] = "the app's password changed after this backup: the restored login needed the current one (every deploy gives it)"
    res["ok"] = res["read_every_table"] and all(c["ok"] for c in res["checks"])
    return res


_ESC = {"n": "\n", "t": "\t", "0": "\0", "\\": "\\"}


def _plain(text: str) -> str:
    """A value as the client writes it without --raw."""
    return re.sub(r"\\([nt0\\])", lambda m: _ESC[m[1]], text)


def table_counts(p, container: str, db: str) -> dict[str, int]:
    got = [_plain(r[0]) for r in rows(p, container, f"SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = {lit(db)} AND TABLE_TYPE IN "
                                                    "('BASE TABLE', 'SYSTEM VERSIONED') ORDER BY 1;")]
    if not got:
        return {}
    with momentary(p, container, db) as r:
        n = [x[0] for x in r.rows("".join(f"SELECT COUNT(*) FROM {ident(t)};\n" for t in got), db, timeout=3600)]
    return dict(zip(got, map(int, n)))


# --------------------------------------------------------------------------- what it says of itself
def sizes(p, container: str) -> dict[str, int]:
    """What each database has on the disk, one directory each, but for the engine's own."""
    du = [ln.split("\t", 1) for ln in p.run(["docker", "exec", container, "du", "-k", "-d", "1", DATA], timeout=300).stdout.splitlines()]
    disk = {d[len(DATA) + 1:]: int(n) * 1024 for n, d in du}
    names = rows(p, container, "SELECT SCHEMA_NAME, CAST(CONVERT(SCHEMA_NAME USING filename) AS BINARY) FROM information_schema.SCHEMATA;")
    return {_plain(n): disk.get(d, 0) for n, d in names if n not in OWN_DATABASES}


def size(p, container: str, db: str | None = None) -> int:
    got = sizes(p, container)
    return got.get(db, 0) if db else sum(got.values())


HEALTH = ("SELECT 's', LOWER(VARIABLE_NAME), VARIABLE_VALUE FROM information_schema.GLOBAL_STATUS WHERE VARIABLE_NAME IN ('THREADS_CONNECTED', 'UPTIME', "
          "'INNODB_BUFFER_POOL_READS', 'INNODB_BUFFER_POOL_READ_REQUESTS', 'SLOW_QUERIES', 'SELECT_FULL_JOIN', 'INNODB_DEADLOCKS', 'MAX_USED_CONNECTIONS');\n"
          "SELECT 's', 'max_connections', @@max_connections;\n"
          "SELECT 's', 'longest_s', COALESCE(MAX(TIME), 0) FROM information_schema.PROCESSLIST WHERE COMMAND IN ('Query', 'Execute') AND USER NOT IN "
          "('root', 'paas-backup', 'event_scheduler', 'system user');\n"
          "SELECT 's', 'idle_in_tx', COUNT(*) FROM information_schema.INNODB_TRX t JOIN information_schema.PROCESSLIST p ON p.ID = t.trx_mysql_thread_id "
          "WHERE p.COMMAND = 'Sleep' AND p.TIME > 5;\n"
          "SELECT 'e', CONCAT(TABLE_SCHEMA, '.', TABLE_NAME), ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA NOT IN ('information_schema', 'mysql', "
          "'performance_schema', 'sys') AND TABLE_TYPE = 'BASE TABLE' AND ENGINE NOT IN ('InnoDB', 'SEQUENCE') ORDER BY 2 LIMIT 20;\n")


def measure_health(p, svc: dict) -> dict:
    """The live figures, in the words the other engines' use (services.health)."""
    got = rows(p, svc["container"], HEALTH, timeout=30)
    s = {r[1]: float(r[2]) for r in got if r[0] == "s"}
    # what it reads for itself when it starts counts as read, and not as asked for: just started, there is no ratio yet
    asked, missed = s.get("innodb_buffer_pool_read_requests", 0), s.get("innodb_buffer_pool_reads", 0)
    return {"connections": {"used": int(s["threads_connected"]), "max": int(s["max_connections"]), "idle_in_tx": int(s["idle_in_tx"]),
                            "most": int(s.get("max_used_connections", 0))},
            "cache_hit": round(1 - missed / asked, 4) if asked > missed else None, "reads": int(asked), "oldest_query_s": int(s["longest_s"]),
            "databases": [{"name": k, "bytes": n} for k, n in sorted(sizes(p, svc["container"]).items())],
            "slow_queries": int(s.get("slow_queries", 0)), "deadlocks": int(s.get("innodb_deadlocks", 0)), "uptime_s": int(s.get("uptime", 0)),
            "not_transactional": [{"table": _plain(r[1]), "engine": r[2]} for r in got if r[0] == "e"]}


def findings(h: dict) -> list[dict]:
    out, c = [], h["connections"]
    if c["max"] and c["used"] / c["max"] >= 0.8:
        out.append({"severity": "high" if c["used"] / c["max"] >= 0.95 else "medium", "title": "Connections almost exhausted",
                    "observations": [f"{c['used']} of {c['max']} connections in use ({c['idle_in_tx']} idle in a transaction)"],
                    "why": "New connections will be refused at the limit; apps usually fail with 'Too many connections'.",
                    "action": "Use a connection pool in the app (or fewer workers); raise the service memory to raise the limit."})
    if c["idle_in_tx"] >= 3:
        out.append({"severity": "medium", "title": "Transactions left open", "observations": [f"{c['idle_in_tx']} connections idle inside a transaction"],
                    "why": "Open transactions hold locks, and the old rows they may still read are kept.",
                    "action": "Find the code path that begins a transaction without committing. The engine ends one after ten minutes."})
    if h["cache_hit"] is not None and h["reads"] > 100000 and h["cache_hit"] < 0.95:
        out.append({"severity": "medium", "title": "Working set larger than memory", "observations": [f"cache hit ratio {h['cache_hit']:.1%} over {h['reads']:,} page reads"],
                    "why": "Reads go to disk instead of the buffer pool; latency rises with load (worse on slow disks).",
                    "action": "Raise the service memory, or add indexes so queries read fewer pages."})
    if h["oldest_query_s"] > 300:
        out.append({"severity": "medium", "title": "Long-running query", "observations": [f"a query has been running for {h['oldest_query_s']} s"],
                    "why": "Long queries hold a snapshot and often signal a missing index or a stuck job.", "action": "Inspect it with SHOW FULL PROCESSLIST; end it with KILL QUERY id."})
    if h["not_transactional"]:
        out.append({"severity": "medium", "title": "Tables outside of transactions",
                    "observations": [f"{x['table']} ({x['engine']})" for x in h["not_transactional"][:5]],
                    "why": "A backup takes a moment of InnoDB tables. One of another engine is read while it is written, and a crash can damage it.",
                    "action": f"ALTER TABLE {h['not_transactional'][0]['table']} ENGINE=InnoDB; in a migration"})
    return out


# --------------------------------------------------------------------------- the shape of a database, for datastate.py
SHAPE = {
    "columns": "SELECT TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COALESCE(COLUMN_DEFAULT, '-'), EXTRA, COALESCE(COLLATION_NAME, '-'), COALESCE(GENERATION_EXPRESSION, '-') "
               "FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = {db}",
    "indexes": "SELECT TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX, COLUMN_NAME, NON_UNIQUE, COALESCE(SUB_PART, '-'), INDEX_TYPE FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = {db}",
    "constraints": "SELECT c.TABLE_NAME, c.CONSTRAINT_NAME, c.CONSTRAINT_TYPE, COALESCE(k.COLUMN_NAME, '-'), COALESCE(k.REFERENCED_TABLE_NAME, '-'), COALESCE(k.REFERENCED_COLUMN_NAME, "
                   "'-'), COALESCE(h.CHECK_CLAUSE, '-') FROM information_schema.TABLE_CONSTRAINTS c LEFT JOIN information_schema.KEY_COLUMN_USAGE k ON k.CONSTRAINT_SCHEMA = "
                   "c.CONSTRAINT_SCHEMA AND k.CONSTRAINT_NAME = c.CONSTRAINT_NAME AND k.TABLE_NAME = c.TABLE_NAME LEFT JOIN information_schema.CHECK_CONSTRAINTS h ON "
                   "h.CONSTRAINT_SCHEMA = c.CONSTRAINT_SCHEMA AND h.TABLE_NAME = c.TABLE_NAME AND h.CONSTRAINT_NAME = c.CONSTRAINT_NAME WHERE c.TABLE_SCHEMA = {db}",
    "views": "SELECT TABLE_NAME, VIEW_DEFINITION, SECURITY_TYPE FROM information_schema.VIEWS WHERE TABLE_SCHEMA = {db}",
    "functions": "SELECT ROUTINE_TYPE, ROUTINE_NAME, COALESCE(DTD_IDENTIFIER, '-'), ROUTINE_DEFINITION, SQL_DATA_ACCESS, SECURITY_TYPE FROM information_schema.ROUTINES "
                 "WHERE ROUTINE_SCHEMA = {db}",
    "triggers": "SELECT EVENT_OBJECT_TABLE, TRIGGER_NAME, ACTION_TIMING, EVENT_MANIPULATION, ACTION_ORDER, ACTION_STATEMENT FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = {db}",
    "database": "SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = {db}",
}


def shape(r: Reader, db: str) -> tuple[dict, dict]:
    """({section: [how many, digest]}, {section: {what: digest}}): what a release's code meets, as services.FP_SCHEMA has it of PostgreSQL."""
    sections, items = {}, {}
    text = "".join(f"SELECT '{k}', x.* FROM ({q.format(db=lit(db))}) x;\n" for k, q in SHAPE.items())
    got: dict[str, list[list[str]]] = {k: [] for k in SHAPE}
    for x in r.rows(text):
        got[x[0]].append(x[1:])
    for k, rs in got.items():
        rs.sort()
        named: dict[str, list[str]] = {}
        for r in rs:
            named.setdefault(".".join(r[:2]) if k in ("columns", "indexes", "constraints", "triggers") else r[0], []).append("\t".join(r))
        sections[k] = [len(named), hashlib.md5("\n".join("\t".join(r) for r in rs).encode(), usedforsecurity=False).hexdigest()]
        items[k] = {n: hashlib.md5("\n".join(v).encode(), usedforsecurity=False).hexdigest()[:8] for n, v in named.items()}
    return sections, items
