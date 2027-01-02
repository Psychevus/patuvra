"""The command that brings an app's database up to date: whose it is, how a server calls it, and who calls it already (R14-356)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import dbmigrate as d  # noqa: E402
import recipes  # noqa: E402
import startcmd  # noqa: E402

PRISMA = {"prisma/schema.prisma": "", "prisma/migrations/migration_lock.toml": "", "prisma/migrations/20260101_init/migration.sql": "x", "prisma/migrations/20260201_more/migration.sql": "x"}
JOURNAL = {"lib/migrations/0000_a.sql": "x", "lib/migrations/meta/_journal.json": "{}"}


def tree(**files):
    return recipes.DictTree({k.replace("__", "/"): v for k, v in files.items()})


def of(files, **more):
    return d.found(recipes.DictTree(files), **more)


class WhatDoesIt(unittest.TestCase):
    def one(self, line):
        parts = startcmd.commands(line)
        self.assertEqual(len(parts), 1, line)
        return d.applies(parts[0])

    def test_the_ways_a_server_calls_it(self):
        for line in ("prisma migrate deploy", "npx prisma migrate deploy --schema db/schema.prisma", "prisma db migrate --no-advance-ref", "prisma --schema=x migrate deploy", "pnpm exec prisma db push --accept-data-loss",
                     "drizzle-kit migrate", "drizzle-kit push --force", "knex migrate:latest --env production", "sequelize db:migrate", "npx sequelize-cli db:migrate",
                     "typeorm migration:run -d dist/data-source.js", "node ace migration:run --force", "mikro-orm migration:up", "tsx lib/db/migrate", "npx tsx lib/db/migrate.ts",
                     "node scripts/run-migrations.js", "node dist/db-migrate.cjs", "bun src/migrate.ts", "alembic upgrade head", "alembic -c db/alembic.ini upgrade head", "flask db upgrade",
                     "flask --app shop db upgrade", "python manage.py migrate --noinput", "python scripts/migrate.py", "aerich upgrade",
                     "bin/rails db:migrate", "./bin/rails db:prepare", "rake db:migrate", "goose -dir migrations postgres x up", "dbmate up", "migrate -path m -database x up",
                     "sqlx migrate run", "diesel migration run", "NODE_ENV=production prisma migrate deploy"):
            with self.subTest(line=line):
                self.assertTrue(self.one(line))

    def test_what_a_person_does_at_a_desk(self):
        for line in ("prisma migrate dev", "prisma migrate reset --force", "prisma generate", "prisma db seed", "prisma studio", "prisma migrate status", "drizzle-kit generate", "drizzle-kit studio",
                     "knex migrate:make x", "knex migrate:rollback", "sequelize db:migrate:undo", "sequelize migration:generate --name x", "typeorm migration:revert",
                     "typeorm migration:create x", "alembic revision -m x", "alembic downgrade -1", "flask db migrate", "flask db downgrade", "node migrate.js down", "tsx db/migrate.ts reset", "python manage.py makemigrations",
                     "goose down", "next build", "node index.js", "tsc", "node scripts/immigrate.js", "node scripts/migrate-config-files.js", "npm run build", "echo migrated", ":"):
            with self.subTest(line=line):
                self.assertFalse(self.one(line))

    def test_a_line_is_taken_apart(self):
        for line, rest, those in (("prisma generate && prisma migrate deploy && next build", "prisma generate && next build", "prisma migrate deploy"),
                                  ("tsx lib/db/migrate && next build", "next build", "tsx lib/db/migrate"), ("next build && X=1 knex migrate:latest", "next build", "X=1 knex migrate:latest"),
                                  ("prisma migrate deploy", "", "prisma migrate deploy"), ("next build", "next build", ""),
                                  ("prisma migrate deploy || true && next build", None, ""), ("prisma migrate deploy; next build", None, ""), ("if x; then prisma migrate deploy; fi", None, "")):
            with self.subTest(line=line):
                self.assertEqual(d.without(line), (line if rest is None else rest, those))


class WhatAProjectHas(unittest.TestCase):
    def test_the_usual_tools(self):
        django = {"manage.py": "", "shop/migrations/0001_initial.py": "x", "shop/migrations/__init__.py": ""}
        knex = {"knexfile.js": "", "db/migrations/20260101120000_a.js": "x"}
        for files, more, want in (
                (PRISMA, {"packages": {"prisma": "6", "@prisma/client": "6"}}, ("Prisma", "prisma/migrations", 2, "prisma migrate deploy")),
                (PRISMA, {"packages": {"@prisma/client": "6"}}, ("Prisma", "prisma/migrations", 2, "")),                 # its program is not among the packages
                ({"migrations/app/20261225T2124_init/migration.json": "{}", "migrations/app/20261225T2124_init/ops.json": "[]"}, {"packages": {"prisma": "8"}},
                 ("Prisma", "migrations/app", 1, "prisma db migrate")),
                ({f"packages/db/{k}": v for k, v in PRISMA.items()}, {"packages": {"prisma": "6"}}, ("Prisma", "packages/db/prisma/migrations", 2, "")),
                ({**JOURNAL, "drizzle.config.ts": "export default { out: './lib/migrations' }"}, {"packages": {"drizzle-kit": "1"}}, ("Drizzle", "lib/migrations", 1, "drizzle-kit migrate")),
                ({"drizzle.config.ts": "x", "drizzle/0000_a.sql": "x"}, {"packages": {"drizzle-orm": "1"}}, ("Drizzle", "drizzle", 1, "")),
                (knex, {"packages": {"knex": "3"}}, ("Knex", "db/migrations", 1, "knex migrate:latest")),
                ({"knexfile.ts": "", "db/migrations/20260101120000_a.ts": "x"}, {"packages": {"knex": "3"}}, ("Knex", "db/migrations", 1, "")),
                ({"knexfile.ts": "", "db/migrations/20260101120000_a.ts": "x"}, {"packages": {"knex": "3", "tsx": "4"}}, ("Knex", "db/migrations", 1, "knex migrate:latest")),
                ({"migrations/20260101120000-a.js": "x"}, {"packages": {"sequelize": "6", "sequelize-cli": "6"}}, ("Sequelize", "migrations", 1, "sequelize db:migrate")),
                ({"src/migrations/1700000000000-a.ts": "x"}, {"packages": {"typeorm": "0"}}, ("TypeORM", "src/migrations", 1, "")),
                ({"alembic.ini": "", "alembic/env.py": "", "alembic/versions/a.py": "x"}, {"names": {"alembic"}}, ("Alembic", "alembic", 1, "alembic upgrade head")),
                ({"backend/alembic.ini": "", "backend/alembic/env.py": "", "backend/alembic/versions/a.py": "x"}, {"names": {"alembic"}}, ("Alembic", "backend/alembic", 1, "")),
                ({"migrations/env.py": "", "migrations/versions/a.py": "x"}, {"names": {"alembic", "flask-migrate"}}, ("Flask-Migrate", "migrations", 1, "flask db upgrade")),
                (django, {"names": {"django", "psycopg"}}, ("Django", "shop/migrations", 1, "python manage.py migrate --noinput")),
                (django, {"names": {"django"}}, ("Django", "shop/migrations", 1, "")),                                   # an SQLite file beside the code
                ({"db/migrate/20260101_a.rb": "x"}, {}, ("Rails", "db/migrate", 1, "")),
                ({"migrations/0001_a.up.sql": "x", "migrations/0001_a.down.sql": "x"}, {}, ("SQL", "migrations", 2, ""))):
            with self.subTest(want=want):
                got = of(files, **more)
                self.assertEqual([(g["tool"], g["dir"], g["files"], g["command"]) for g in got], [want])

    def test_none(self):
        for files, more in (({"index.js": ""}, {}), ({"drizzle.config.ts": "x"}, {"packages": {"drizzle-kit": "1"}}), ({"supabase/migrations/1.sql": "x"}, {}),
                            ({"manage.py": ""}, {"names": {"django"}}), (PRISMA, {"packages": {"express": "5"}, "scripts": {}})):
            with self.subTest(files=files):
                self.assertEqual([g for g in of(files, **more) if g["tool"] != "SQL"], [])

    def test_the_projects_own_line_wins(self):
        packages = {"prisma": "6", "tsx": "4", "drizzle-kit": "1"}
        for scripts, want in (({"db:migrate": "npx tsx lib/db/migrate.ts"}, "tsx lib/db/migrate.ts"), ({"db:migrate": "prisma migrate dev"}, "prisma migrate deploy"),
                              ({"migrate": "prisma migrate dev", "migrate:deploy": "prisma migrate deploy --schema x"}, "prisma migrate deploy --schema x"),
                              ({"db:migrate": "npm run x", "x": "NODE_ENV=production tsx db/migrate.ts"}, "NODE_ENV=production tsx db/migrate.ts"),
                              ({"db:migrate": "tsx --env-file=.env db/migrate.ts"}, "prisma migrate deploy"), ({"db:migrate": "docker compose up -d && tsx migrate.ts"}, "prisma migrate deploy"),
                              ({"deploy": "vercel deploy"}, "prisma migrate deploy"), ({"premigrate": "tsx migrate.ts"}, "prisma migrate deploy")):
            with self.subTest(scripts=scripts):
                self.assertEqual(of(PRISMA, packages=packages, scripts=scripts)[0]["command"], want)
        self.assertEqual(of(PRISMA, packages=packages, scripts={"db:migrate": "tsx b/migrate.ts"}, build="tsx a/migrate.ts")[0]["command"], "tsx a/migrate.ts")
        self.assertEqual(of({"package.json": "{}"}, packages=packages, build="prisma db push"),
                         [{"tool": "package.json", "dir": "package.json", "files": 0, "command": "prisma db push", "itself": ""}])
        self.assertEqual(of({"package.json": "{}"}, packages=packages, scripts={"db:migrate": "tsx a/migrate.ts"}), [])     # a script alone is no sign of a database

    def test_who_does_it_already(self):
        packages = {"prisma": "6"}
        for start, want in (("prisma migrate deploy && node server.js", "prisma migrate deploy"), ("node server.js", ""), ("prisma migrate deploy; node a.js", "prisma migrate deploy"),
                            ("node migrate.js", ""), ("", "")):
            with self.subTest(start=start):
                self.assertEqual(of(PRISMA, packages=packages, start=start)[0]["itself"], want)

    def test_an_image_that_does_it(self):
        script = "#!/bin/sh\nset -e\n# npx prisma migrate deploy\n{}\nexec \"$@\"\n"
        rails = "#!/bin/bash -e\nif [ \"${@: -2:1}\" == \"./bin/rails\" ]; then\n  ./bin/rails db:prepare\nfi\nexec \"${@}\"\n"
        for cmd, files, want in (('["./start.sh"]', {"start.sh": script.format("npx prisma migrate deploy")}, "npx prisma migrate deploy"),
                                 ('["/app/docker/entry.sh"] ["node", "server.js"]', {"docker/entry.sh": script.format("alembic upgrade head"), "server.js": "x"}, "alembic upgrade head"),
                                 ('["/rails/bin/docker-entrypoint"] ["./bin/rails", "server"]', {"bin/docker-entrypoint": rails}, "./bin/rails db:prepare"),
                                 ('["sh", "-c", "prisma migrate deploy && node server.js"]', {}, "prisma migrate deploy"), ("prisma migrate deploy && node server.js", {}, "prisma migrate deploy"),
                                 ('["npm", "run", "start:prod"]', {}, "knex migrate:latest"), ('["node", "server.js"]', {"server.js": "require('./migrate')"}, ""), ("", {}, ""),
                                 ('["./start.sh"]', {"start.sh": script.format("echo hi")}, ""), ('["./gone.sh"]', {}, ""), ("[broken", {}, "")):
            with self.subTest(cmd=cmd):
                self.assertEqual(d.in_an_image(recipes.DictTree(files), cmd, {"knex": "3"}, {"start:prod": "knex migrate:latest && node a.js"}), want)

    def test_a_program_that_does_it(self):
        for text in ("sqlx::migrate!().run(&db).await?;", "embed_migrations!(\"m\");", "goose.SetBaseFS(fs)", "m, err := migrate.NewWithSourceInstance(", "db.AutoMigrate(&User{})", "migrationsRun: true,",
                     "command.upgrade(cfg, 'head')", "call_command('migrate')"):
            self.assertTrue(d.IN_CODE.search(text), text)
        for text in ("migrationsRun: false", "db.migrate()", "call_command('collectstatic')"):
            self.assertFalse(d.IN_CODE.search(text), text)

    def test_the_address_of_a_database(self):
        for name in ("DATABASE_URL", "POSTGRES_URL", "MYSQL_HOST", "DB_HOST", "PGHOST", "APP_DB", "SHOP_DB_URL", "DATABASE_PUBLIC_URL", "DBHOST", "SQL_DSN"):
            self.assertTrue(d.ADDRESS.search(name), name)
        for name in ("REDIS_URL", "SECRET_KEY", "PAGE_SIZE", "FEEDBACK_URL", "SANDBOX", "ADB"):
            self.assertFalse(d.ADDRESS.search(name), name)

    def test_what_this_server_can_run_itself(self):
        postgres, mariadb, valkey = "postgres", "mariadb", "valkey"
        for name, packages, want in (("DATABASE_URL", "", postgres), ("POSTGRES_URL", "pg\nmysql2", postgres), ("SHOP_PG_URL", "express", postgres), ("REDIS_URL", "mysql2", valkey),
                                     ("VALKEY_URI", "", valkey), ("MYSQL_URL", "", mariadb), ("MARIADB_URL", "pg", mariadb), ("JAWSDB_URL", "", mariadb), ("CLEARDB_DATABASE_URL", "", mariadb), ("MONGODB_URI", "", None), ("API_URL", "pg", None),
                                     *(("DATABASE_URL", x, mariadb) for x in ("express\nmysql2", "PyMySQL==1.1", "mysqlclient>=2", "github.com/go-sql-driver/mysql v1.9.3", "mariadb", "mysql")),
                                     *(("DATABASE_URL", x, postgres) for x in ("mysql2\npg", "pymysql\npsycopg2-binary==2.9", "mysql2\ngithub.com/jackc/pgx/v5 v5.7", "mysql\npostgresql", "mysql-schema-ts",
                                                                              "mysql2\n@neondatabase/serverless", "mysql\nasyncpg"))):
            with self.subTest(name=name, packages=packages):
                self.assertEqual(d.served_here(name, packages), want)


if __name__ == "__main__":
    unittest.main()
