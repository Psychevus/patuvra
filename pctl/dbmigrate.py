"""What brings a project's database to the state that the code of a release wants: which tool that is, the command of it that a server runs where
nobody is there to answer, and where the project's own build or start calls it (text in, text out; nothing is run).

Up to 0.26 the launch wizard said that migrations run before traffic switches, and nothing ran them: the place for the command is [release] in
paas.toml (docs/jobs.md), and only an imported deploy file filled it in (R14-356)."""
from __future__ import annotations

import json
import re

import startcmd

# How the tools with words of their own are told to do it. Every other one is known by the word migrate (CALLED_SO).
CALLS = {"prisma": (("migrate", "deploy"), ("db", "push"), ("db", "migrate"), ("db", "update"), ("db", "init")), "drizzle-kit": (("migrate",), ("push",)), "alembic": (("upgrade",),),
         "flask": (("db", "upgrade"),), "aerich": (("upgrade",),), "goose": (("up",),), "dbmate": (("up",), ("migrate",)),
         "rails": (("db:migrate",), ("db:prepare",)), "rake": (("db:migrate",), ("db:prepare",))}
# knex migrate:latest, sequelize db:migrate, typeorm migration:run, manage.py migrate; tsx lib/db/migrate.ts, node scripts/run-migrations.js
CALLED_SO = re.compile(r"(?:[\w-]{1,30}:){0,2}migrat(?:e|ions?)(?::(?:run|up|latest|deploy|apply|all|prod|production))?"
                       r"|(?:[\w.-]{0,60}/){0,8}(?:(?:db|database|run|do)[_-]?)?migrat(?:e|ions?)(?:[_-](?:db|database|deploy|prod|run|up))?(?:\.[cm]?[jt]s|\.py|\.sh)?", re.I)
# Words of one who develops: such a command asks, writes new files, only looks, or takes something back.
AT_A_DESK = {"dev", "reset", "generate", "create", "make", "new", "add", "init", "diff", "down", "rollback", "revert", "undo", "studio", "status",
             "introspect", "pull", "check", "list", "drop", "refresh", "fresh", "help"}
# The script of package.json that a project runs for it on its server. What is in it is judged as well.
SCRIPT = re.compile(r"(?:(?:db|database|prisma|drizzle|knex|typeorm|sequelize)[:-])?(?:migrate|migrations?[:-](?:run|up)|deploy)(?:[:-](?:deploy|latest|up|run|prod|production))?")
IN_PRODUCTION = re.compile(r"[:-](?:deploy|prod|production)$")
SQL_FILES = re.compile(r"(?P<dir>(?:[\w.-]{1,60}/){0,4}(?:migrations?|migrate))/(?:[\w.-]{1,120}/)?[\w.-]{1,160}\.(?:sql|rb)")
PRISMA_FILES = re.compile(r"(?P<dir>(?:[\w.-]{1,60}/){0,4}migrations)/[^/]{1,200}/migration\.sql")
PRISMA_8_FILES = re.compile(r"(?P<dir>(?:[\w.-]{1,60}/){0,4}migrations/app)/[^/]{1,200}/migration\.json")        # no `migrate deploy` there any more
DJANGO_FILES = re.compile(r"(?P<dir>(?:[\w.-]{1,60}/){0,4}migrations)/\d{4}_\w{1,160}\.py")
CODE_FILES = re.compile(r"(?P<dir>(?:[\w.-]{1,60}/){0,4}migrations)/\d{8,17}[_-][\w-]{1,160}\.[cm]?[jt]s")
VERSIONS = re.compile(r"(?P<dir>(?:[\w.-]{1,60}/){0,4}[\w.-]{1,60})/versions/[\w.-]{1,200}\.py")
# A program that does it itself when it starts.
IN_CODE = re.compile(r"\bsqlx::migrate!|\bembed_migrations!|\bMigrator::up\b|\bgoose\.(?:Up|UpContext|SetBaseFS|NewProvider)\b|\bmigrate\.New(?:With\w{1,40})?\("
                     r"|\.AutoMigrate\(|\bmigrationsRun\s*:\s*true\b|\bcommand\.upgrade\(|\bcall_command\(\s*['\"]migrate['\"]")
# The names that people give to the address of a database.
ADDRESS = re.compile(r"DATABASE|POSTGRES|MYSQL|MARIADB|(?:^|_)(?:DB|PG|DSN)(?:_|$)|^PG[A-Z]|^DB[A-Z]")
# What a Python project has when its database is a server of its own, and not a file beside the code (which a running app cannot write).
SERVER_DRIVERS = {"psycopg", "psycopg2", "psycopg2-binary", "psycopg-binary", "mysqlclient", "pymysql", "asyncpg", "oracledb", "cx-oracle", "mssql-django"}
# The databases that this server runs itself (docs/services.md), as people call them. Which one a project talks to is in the names of its packages.
SERVED = {"postgres": "PostgreSQL", "mariadb": "MariaDB", "valkey": "Redis"}
SPEAKS_MYSQL = re.compile(r"(?<![\w-])(?:mysql2?|mariadb|mysqlclient|pymysql|aiomysql|asyncmy|mysql-connector-python)(?![\w-])", re.I)
SPEAKS_POSTGRES = re.compile(r"(?<![\w-])(?:pg|pgx|pq|postgres(?:ql)?|psycopg[23]?(?:-binary)?|asyncpg|@prisma/adapter-pg|@neondatabase/serverless)(?![\w-])", re.I)


def served_here(name: str, packages: str = "") -> str | None:
    """The kind of service on this server (one of SERVED) that a variable of this name can hold the address of: MariaDB for a name that says MySQL, and
    where the project's packages speak to MySQL and to no PostgreSQL."""
    if re.search(r"MYSQL|MARIADB|JAWSDB|CLEARDB", name):
        return "mariadb"
    if re.search(r"DATABASE_URL|POSTGRES|PG_?URL|PGHOST", name):
        return "mariadb" if SPEAKS_MYSQL.search(packages) and not SPEAKS_POSTGRES.search(packages) else "postgres"
    return "valkey" if re.search("REDIS|VALKEY", name) else None


def applies(c: startcmd.Command) -> bool:
    """Is this the command that a server gives, once for each release?"""
    w = [x for x in c.tool if x]
    if not w:
        return False
    if known := CALLS.get(w[0].rsplit("/", 1)[-1]):
        return any(tuple(w[i:i + len(call)]) == call for call in known for i in range(1, len(w)))
    if AT_A_DESK & {p for x in w[1:] for p in x.lower().split(":")}:
        return False
    return any(CALLED_SO.fullmatch(x) for x in w)


def without(line: str) -> tuple[str, str]:
    """(the line without the commands that do it, those commands), of a plain chain of commands; else the line as it is."""
    parts = startcmd.commands(line)
    if not parts or any(c.joined not in ("", "&&") for c in parts) or not any(applies(c) for c in parts):
        return line, ""
    rest, those = ([line[c.start:c.end] for c in parts if applies(c) is yes] for yes in (False, True))
    return " && ".join(rest), " && ".join(those)


def of_scripts(scripts: dict, packages) -> str:
    """What package.json's own script for it runs, "" when there is none that fits a server."""
    for name in sorted((k for k in scripts if SCRIPT.fullmatch(k)), key=lambda k: (not IN_PRODUCTION.search(k), len(k), k)):
        line = startcmd.spelled_out(scripts[name], scripts, packages)
        parts = startcmd.commands(line)
        if parts and all(c.joined in ("", "&&") and applies(c) for c in parts) and "--env-file" not in line:       # a file that is not in Git
            return line
    return ""


def _folder(tree, rx: re.Pattern) -> tuple[str, int]:
    """(the folder with most files of that kind, how many)"""
    seen: dict[str, int] = {}
    for f in tree.files():
        if m := rx.fullmatch(f):
            seen[m["dir"]] = seen.get(m["dir"], 0) + 1
    best = max(sorted(seen), key=lambda d: seen[d], default="")
    return best, seen.get(best, 0)


def _of_node(tree, packages) -> list[tuple[str, str, int, str]]:
    """(tool, folder, files, command) by what lies in the repository."""
    out = []
    where, n = _folder(tree, PRISMA_FILES)
    if n and ("prisma" in packages or "@prisma/client" in packages):
        out.append(("Prisma", where, n, "prisma migrate deploy" if "prisma" in packages and where == "prisma/migrations" else ""))
    where, n = _folder(tree, PRISMA_8_FILES)
    if n and "prisma" in packages:
        out.append(("Prisma", where, n, "prisma db migrate" if where == "migrations/app" else ""))
    config = next((f for f in ("drizzle.config.ts", "drizzle.config.js", "drizzle.config.mjs", "drizzle.config.cjs", "drizzle.config.json") if tree.has(f)), None)
    if config:
        m = re.search(r"\bout['\"]?\s*:\s*['\"`]([^'\"`\n]{1,200})['\"`]", tree.read(config) or "")
        where = (m[1] if m else "drizzle").removeprefix("./").strip("/")
        n = sum(1 for f in tree.files() if f.startswith(where + "/") and f.endswith(".sql"))
        if n:                                                     # a project that only pushes its schema has none
            out.append(("Drizzle", where, n, "drizzle-kit migrate" if "drizzle-kit" in packages else ""))
    where, n = _folder(tree, CODE_FILES)
    if n and "knex" in packages:
        file = next((f for f in ("knexfile.js", "knexfile.cjs", "knexfile.mjs", "knexfile.ts") if tree.has(f)), "")
        ready = file and (not file.endswith(".ts") or "tsx" in packages or "ts-node" in packages)
        out.append(("Knex", where, n, "knex migrate:latest" if ready else ""))
    elif n and "sequelize" in packages:
        out.append(("Sequelize", where, n, "sequelize db:migrate" if "sequelize-cli" in packages else ""))
    elif n:
        out.append(("TypeORM" if "typeorm" in packages else "JavaScript", where, n, ""))
    return out


def _of_python(tree, names) -> list[tuple[str, str, int, str]]:
    out = []
    where, n = _folder(tree, VERSIONS)
    if n and tree.has(f"{where}/env.py"):
        if "flask-migrate" in names:
            out.append(("Flask-Migrate", where, n, "flask db upgrade" if where == "migrations" else ""))
        else:
            out.append(("Alembic", where, n, "alembic upgrade head" if tree.has("alembic.ini") and "alembic" in names else ""))
    where, n = _folder(tree, DJANGO_FILES)
    if tree.has("manage.py") and "django" in names and (n or SERVER_DRIVERS & set(names)):       # Django's own parts have migrations as well
        out.append(("Django", where or "manage.py", n, "python manage.py migrate --noinput" if SERVER_DRIVERS & set(names) else ""))
    return out


def found(tree, packages=(), scripts: dict | None = None, names=(), build: str = "", start: str = "") -> list[dict]:
    """What the project has of it: [{tool, dir, files, command, itself}, ...]. `command` is the line for [release] ("" where none is known), `itself`
    the part of `start`, what the app is started with, that does it already. `packages` and `scripts` are package.json's, `names` those of the
    Python packages, `build` what its build script would run. A line that the project wrote itself wins over the tool's usual one."""
    seen = [*_of_node(tree, packages), *_of_python(tree, names)]
    if not seen:
        where, n = _folder(tree, SQL_FILES)
        seen = [("Rails" if where == "db/migrate" else "SQL", where, n, "")] if n and where != "supabase/migrations" else []
    out = [{"tool": tool, "dir": where, "files": n, "command": command, "itself": ""} for tool, where, n, command in seen]
    own = build or of_scripts(scripts or {}, packages)
    if own and out:
        out[0]["command"] = own
    elif build:
        out = [{"tool": "package.json", "dir": "package.json", "files": 0, "command": own, "itself": ""}]
    parts = startcmd.commands(start) or []
    if out and (does := [start[c.start:c.end] for c in parts[:-1] if applies(c)]):
        out[0]["itself"] = " && ".join(does)
    return out


def in_an_image(tree, start: str, packages=(), scripts: dict | None = None) -> str:
    """What CMD and ENTRYPOINT of a Dockerfile (`start`, one after the other) do of it: themselves, or in the script of the repository that they name."""
    lines = []
    for part in re.findall(r"\[[^\]\n]{1,2000}\]|[^\[\]\n]{1,2000}", start):
        try:
            lines.append(startcmd.line_of(json.loads(part)) if part.startswith("[") else part.strip())
        except ValueError:
            continue
    for line in lines:
        parts = startcmd.commands(startcmd.spelled_out(line, scripts or {}, packages)) or []
        if does := next((c for c in parts if applies(c)), None):
            return " ".join([*does.env, *does.words])
        for name in {w.rsplit("/", 1)[-1] for c in parts for w in c.words if re.fullmatch(r"[\w./-]{1,200}", w)}:
            path = min((f for f in tree.files() if f.rsplit("/", 1)[-1] == name and not f.endswith((".js", ".ts", ".py"))), key=lambda f: (f.count("/"), f), default=None)
            if path and (does := in_a_script(tree.read(path) or "")):
                return does
    return ""


def in_a_script(text: str) -> str:
    """The first command of a start script (docker-entrypoint.sh) that does it, "" when none does."""
    for line in text.splitlines()[:400]:
        line = line.strip().removesuffix("\\").removeprefix("exec ").strip()
        if not line or line.startswith("#") or len(line) > 400:
            continue
        for c in startcmd.commands(line.removesuffix("; then").removesuffix(" then")) or []:
            if applies(c):
                return line[c.start:c.end]
    return ""
