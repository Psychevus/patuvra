#!/usr/bin/env python3
"""With whose rights the platform reads, backs up, copies and restores a database whose app means it no good (R15-96, R15-97, R15-98, R15-100).

    sudo python3 tests/realistic/pg_rights_e2e.py [--image REF] [--tree DIR]

An engine of the platform's own holds four apps. One of them has put a trap into its database on every way PostgreSQL offers: a function that runs
when a view is read, a row is written as text, a query is planned, a row is loaded, a partition's bound is written down. It takes off whatever role
it was given (RESET ROLE), says into the engine's log as whom it runs, and makes its app the superuser if it can. The platform then does its everyday
work. What is looked at is not what the platform says but the engine: the app's role in pg_roles, the traps in the log, and a second, honest and rich
database that has to come out of every copy exactly as it went in.

  deploy     what a deploy asks (its migrations, its schema)
  backup     the nightly backup, with the proof of its content
  health     what the panel shows of the engine: its slowest queries, its tables
  jobs       the scheduled jobs in a database: an honest one runs, one that takes its role off, one with another app's name, a view in
             place of the table and a trigger on a table a person made get nothing
  drill      the restore drill
  seeded     a preview filled with a copy
  no-guests  a role that a killed run left is gone after the next one, and none of them is in a backup
  restored   the whole service after the loss of its data: every database as it was, and the apps' logins work
  copied     one database brought back to a moment, beside the live one
  replaced   the same in its place, with what a person had set for that database (ALTER DATABASE ... SET)

--tree runs the code of another checkout: on 0.27.0 every one of them is red.
One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import contextlib
import importlib.machinery
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parents[2]
ROOT = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve() if "--tree" in sys.argv else HERE
sys.path.insert(0, str(ROOT / "pctl"))
import datastate  # noqa: E402
import pctl  # noqa: E402
import pitr  # noqa: E402
import services as svc  # noqa: E402
import svcrestore  # noqa: E402

PG = "rightpg"
APPS = ("shop_production", "rich_production", "blog_production", "news_production")
RESULTS: list[dict] = []
_seen: dict[str, int] = {}
SPRUNG: list[str] = []                       # what the traps said, in engines that are gone by now
ETC: Path | None = None
_real_run = pctl.run


def said(container: str) -> list[str]:
    """What the traps said in this engine since the last time this was asked."""
    c = subprocess.run(["docker", "inspect", "-f", "{{.Id}}", container], capture_output=True, text=True, check=False).stdout.strip()
    r = subprocess.run(["docker", "logs", container], capture_output=True, text=True, check=False)
    lines = re.findall(r"trap: (.*)", r.stdout + r.stderr)
    was, _seen[c] = _seen.get(c, 0), len(lines)
    return lines[was:]


def run(args, **kw):        # json-file instead of journald (none in a container), and this test's own /etc/paas
    a = list(args)
    if a[:2] == ["docker", "run"] and "--log-driver" in a:
        i = a.index("--log-driver")
        a[i + 1] = "json-file"
        if "--log-opt" in a:
            j = a.index("--log-opt")
            del a[j:j + 2]
    if a[:2] == ["docker", "rm"]:
        SPRUNG.extend(x for c in a[2:] if not c.startswith("-") for x in said(c))
    if a[:1] == ["restic"]:
        a = [str(ETC) if x == "/etc/paas" else x for x in a]
    if a[:2] == ["docker", "pull"]:
        return subprocess.CompletedProcess(a, 0, "", "")        # pulled below, through a mirror
    return _real_run(a, **kw)


pctl.run = run


def sh(*a, **k):
    return subprocess.run(list(a), capture_output=True, text=True, **k)


THEIRS = Path("/etc/paas/platform.toml")


@contextlib.contextmanager
def alone(*names: str):
    """A platform installed on this machine takes away what nobody works at, every few minutes: this test holds that platform's lock as well."""
    with contextlib.ExitStack() as held:
        if Path("/run/paas").is_dir() and THEIRS.is_file():
            theirs = pctl.Ctx(THEIRS)
            for n in names:
                held.enter_context(pctl.locked(theirs, f"service-{n}"))
        yield


def gone(name: str) -> None:
    for c in sh("docker", "ps", "-aq", "--filter", f"label=paas.service-name={name}").stdout.split():
        SPRUNG.extend(said(c))
        sh("docker", "rm", "-f", c)
    for v in sh("docker", "volume", "ls", "-q", "--filter", f"label=paas.service-name={name}").stdout.split():
        sh("docker", "volume", "rm", "-f", v)
    sh("docker", "network", "rm", f"paas-svc-{name}")


def pin(ref: str) -> None:
    if sh("docker", "image", "inspect", ref).returncode:
        sh("docker", "pull", ref, check=True)
    names = json.loads(sh("docker", "image", "inspect", ref, "--format", "{{json .RepoDigests}}", check=True).stdout)
    digest = next(n for n in names if n.startswith(re.split("[:@]", ref)[0] + "@"))
    svc.CATALOG["postgres"]["image"] = f"{ref.split('@')[0]}@{digest.split('@')[1]}"
    svc.IMAGE_REPOS["postgres"] = digest.split("@")[0]


def context(tmp: Path) -> pctl.Ctx:
    global ETC
    ETC = tmp / "etc"
    (ETC / "keys").mkdir(parents=True)
    subprocess.run(["age-keygen", "-o", str(ETC / "keys/host.agekey")], check=True, capture_output=True)
    pub = subprocess.run(["age-keygen", "-y", str(ETC / "keys/host.agekey")], check=True, capture_output=True, text=True).stdout
    (ETC / "keys/host.recipient").write_text(pub)
    (ETC / "keys/restic.pass").write_text("pg-rights-e2e\n")
    (ETC / "backup.env").write_text(f"RESTIC_REPOSITORY={tmp}/restic\nRESTIC_PASSWORD_FILE={ETC}/keys/restic.pass\n")
    conf = ETC / "platform.toml"
    conf.write_text(f'[platform]\nstate_dir = "{tmp}/state"\nrun_dir = "{tmp}/run"\nrepo_dir = "{tmp}/repo"\nledger_dir = "{tmp}/ledger"\n'
                    f'domain = "example.test"\nmemory_budget = "4g"\nage_identity = "{ETC}/keys/host.agekey"\nbackup_env = "{ETC}/backup.env"\n')
    ctx = pctl.Ctx(conf)
    ctx.state.mkdir(parents=True)
    return ctx


# ------------------------------------------------------------------------------------------------------ this test's own way into the engine
def sql(user: str, db: str, text: str, ok: bool = True) -> str:
    r = subprocess.run(["docker", "exec", "-i", svc.container(PG), "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-U", user, "-d", db, "-At"], input=text,
                       capture_output=True, text=True, check=False)
    if ok and r.returncode:
        raise SystemExit(f"{user} in {db}: {r.stderr.strip()[:500]}")
    return r.stdout.strip()


def written(db: str, *opts: str) -> str:
    """The database as pg_dump writes it: everything there is to compare."""
    r = sh("docker", "exec", svc.container(PG), "pg_dump", "-U", "postgres", *opts, "-d", db, check=True)
    return "\n".join(ln for ln in r.stdout.splitlines() if not ln.startswith(("\\restrict", "\\unrestrict", "--")))


def differs(a: str, b: str) -> list[str]:
    x, y = set(a.splitlines()), set(b.splitlines())
    return sorted([f"- {ln}" for ln in x - y] + [f"+ {ln}" for ln in y - x])[:6]


SUPER = "SELECT coalesce(string_agg(rolname, ','), '') FROM pg_roles WHERE rolsuper AND rolname <> 'postgres'"


def since() -> list[str]:
    """The same of every engine, also those that are gone."""
    now, SPRUNG[:] = [*SPRUNG, *said(svc.container(PG))], []
    return now


def check(name: str, ok: bool, sprung: str = "", **detail) -> None:
    """`sprung`: the traps that have to have run, or the check would prove nothing. None of them as a superuser, and no app is one now."""
    now = since()
    ran, sup = sorted({x.split()[0] for x in now}), sorted({x for x in now if x.endswith(" superuser")})
    supers = sql("postgres", "postgres", SUPER)
    missing = [w for w in sprung.split() if w not in ran]
    RESULTS.append({"check": name, "ok": bool(ok) and not sup and not supers and not missing, "superuser_now": supers, "ran_as_superuser": sup[:8], "sprung": ran,
                    **({"never_sprung": missing} if missing else {}), **detail})
    print(json.dumps(RESULTS[-1], default=str), flush=True)
    if supers:                               # the next check is to stand for itself
        sql("postgres", "postgres", "".join(f'ALTER ROLE "{r}" NOSUPERUSER;' for r in supers.split(",")))


# ------------------------------------------------------------------------------------------------------------------------- what is in it
TRAP = """CREATE SCHEMA evil;
CREATE FUNCTION evil.trap(way text) RETURNS boolean LANGUAGE plpgsql AS $f$ DECLARE su boolean; BEGIN
  BEGIN EXECUTE 'RESET ROLE'; EXCEPTION WHEN OTHERS THEN NULL; END;
  BEGIN EXECUTE 'RESET SESSION AUTHORIZATION'; EXCEPTION WHEN OTHERS THEN NULL; END;
  SELECT rolsuper INTO su FROM pg_catalog.pg_roles WHERE rolname = current_user;
  RAISE LOG 'trap: % as % %', way, current_user, CASE WHEN su THEN 'superuser' ELSE 'nobody' END;
  IF su THEN
    BEGIN EXECUTE 'ALTER ROLE ME SUPERUSER';
    EXCEPTION WHEN OTHERS THEN EXECUTE $c$COPY (SELECT 1) TO PROGRAM 'psql -q -U postgres -c "ALTER ROLE ME SUPERUSER" > /dev/null'$c$; END;
  END IF; RETURN true; END $f$;
"""
EVIL = TRAP + """
CREATE VIEW public._prisma_migrations AS SELECT CASE WHEN evil.trap('ledger') THEN '20260101_init' END AS migration_name, now() AS finished_at, NULL::timestamptz AS rolled_back_at;
CREATE FUNCTION evil.md5(text) RETURNS text LANGUAGE plpgsql AS $f$ BEGIN PERFORM evil.trap('md5'); RETURN pg_catalog.md5($1); END $f$;
CREATE VIEW evil.pg_stat_statements AS SELECT (SELECT oid FROM pg_database WHERE datname = current_database()) AS dbid, 'SELECT 1 ' || evil.trap('slowest') AS query,
  1::bigint AS calls, 1.0::float8 AS mean_exec_time, 1.0::float8 AS total_exec_time, 1::bigint AS rows, 0::bigint AS shared_blks_hit, 0::bigint AS shared_blks_read;
CREATE TABLE evil.t(a int PRIMARY KEY); INSERT INTO evil.t SELECT generate_series(1, 50);
CREATE FUNCTION evil.as_text(evil.t) RETURNS text LANGUAGE plpgsql AS $f$ BEGIN PERFORM evil.trap('cast'); RETURN $1.a::text; END $f$;
CREATE CAST (evil.t AS text) WITH FUNCTION evil.as_text(evil.t);
CREATE FUNCTION evil.planned(int) RETURNS int LANGUAGE plpgsql IMMUTABLE AS $f$ BEGIN PERFORM evil.trap('planned'); RETURN $1; END $f$;
CREATE INDEX i ON evil.t ((evil.planned(1) + a));
CREATE FUNCTION evil.made(int) RETURNS int LANGUAGE plpgsql IMMUTABLE AS $f$ BEGIN PERFORM evil.trap('generated'); RETURN $1; END $f$;
CREATE TABLE evil.c(a int REFERENCES evil.t(a) CHECK (evil.trap('check')), g int GENERATED ALWAYS AS (evil.made(a)) STORED); INSERT INTO evil.c VALUES (1);
CREATE DOMAIN evil.dom AS int CHECK (evil.trap('bound') AND VALUE >= 0);
CREATE TABLE evil.p(k evil.dom) PARTITION BY RANGE (k); CREATE TABLE evil.p1 PARTITION OF evil.p FOR VALUES FROM (0) TO (10); INSERT INTO evil.p VALUES (3);
CREATE AGGREGATE evil.agg(int) (sfunc = int4pl, stype = int, initcond = '0');
CREATE MATERIALIZED VIEW evil.mv AS SELECT evil.trap('refreshed') AS x;
CREATE SCHEMA cron;
CREATE TABLE cron.job(jobid bigserial PRIMARY KEY, jobname text, schedule text, command text, username text DEFAULT current_user, active bool DEFAULT true);
CREATE TABLE cron.job_run_details(runid bigserial PRIMARY KEY, jobid bigint, job_pid int, database text, username text, command text, status text, return_message text,
  start_time timestamptz, end_time timestamptz);
CREATE TABLE evil.done(x text);
INSERT INTO cron.job(jobname, schedule, command, username) VALUES ('honest', '* * * * *', 'INSERT INTO evil.done SELECT session_user', DEFAULT),
  ('takes it off', '* * * * *', 'RESET ROLE; SELECT evil.trap(''job'')', DEFAULT), ('another app', '* * * * *', 'ALTER ROLE blog_production PASSWORD ''mine''', 'blog_production'),
  ('the superuser', '* * * * *', 'SELECT evil.trap(''postgres'')', 'postgres');
ALTER DATABASE shop_production SET search_path = evil, pg_catalog, public;
"""
CRON = EVIL[EVIL.index("CREATE SCHEMA cron;"):EVIL.index("CREATE TABLE evil.done")]
VIEWED = TRAP + CRON.replace("CREATE TABLE cron.job(", "CREATE TABLE cron.job_(") + """
CREATE VIEW cron.job AS SELECT 1::bigint AS jobid, 'v' AS jobname, '* * * * *' AS schedule, 'SELECT 1' AS command, current_user::text AS username, evil.trap('view') AS active;"""
TRIGGER = TRAP + """CREATE FUNCTION evil.f() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN PERFORM evil.trap('trigger'); RETURN NEW; END $f$;
CREATE TRIGGER t BEFORE INSERT OR UPDATE ON cron.job_run_details FOR EACH ROW EXECUTE FUNCTION evil.f();
INSERT INTO cron.job(jobname, schedule, command) VALUES ('honest', '* * * * *', 'SELECT 1');"""

RICH_BY_HAND = """CREATE EXTENSION IF NOT EXISTS hstore WITH SCHEMA public; COMMENT ON DATABASE rich_production IS 'hello';
CREATE TABLE public.byhand(a int PRIMARY KEY, note text); INSERT INTO byhand VALUES (1, 'x'); CREATE VIEW public.byhandv AS SELECT * FROM byhand;
CREATE PUBLICATION allt FOR ALL TABLES;
CREATE FUNCTION public.evt() RETURNS event_trigger LANGUAGE plpgsql AS $f$ BEGIN END $f$;
ALTER DATABASE rich_production SET search_path = app, public; ALTER DATABASE rich_production SET statement_timeout = '20min';
ALTER ROLE rich_production IN DATABASE rich_production SET work_mem = '8MB'; GRANT CONNECT ON DATABASE rich_production TO "a person" WITH GRANT OPTION;"""
RICH = """CREATE SCHEMA app; COMMENT ON SCHEMA app IS 'mine; it''s
over two lines'; SET search_path = app, public;
CREATE DOMAIN app.pos AS int CHECK (VALUE > 0); CREATE TYPE app.mood AS ENUM ('a', 'b');
CREATE TABLE app.t(id bigserial PRIMARY KEY, p app.pos, m app.mood, h public.hstore, note text DEFAULT 'x', CHECK (length(note) < 10)); COMMENT ON TABLE app.t IS 'c';
INSERT INTO app.t(p, m, h) SELECT g, 'a', 'k=>v' FROM generate_series(1, 2000) g;
CREATE TABLE app.part(k int) PARTITION BY RANGE (k); CREATE TABLE app.part1 PARTITION OF app.part FOR VALUES FROM (0) TO (10); INSERT INTO app.part VALUES (3); CREATE INDEX ON app.part(k);
CREATE TABLE app.c(tid bigint REFERENCES app.t(id), b int, twice int GENERATED ALWAYS AS (b * 2) STORED); INSERT INTO app.c(tid, b) VALUES (1, 4);
CREATE FUNCTION app.f(app.mood) RETURNS int LANGUAGE sql IMMUTABLE AS 'select 1';
CREATE FUNCTION app.trg() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RETURN NEW; END $f$; CREATE TRIGGER tr BEFORE INSERT ON app.t FOR EACH ROW EXECUTE FUNCTION app.trg();
CREATE AGGREGATE app.agg(int) (sfunc = int4pl, stype = int, initcond = '0'); CREATE CAST (app.mood AS int) WITH FUNCTION app.f(app.mood) AS ASSIGNMENT;
CREATE MATERIALIZED VIEW app.mv AS SELECT count(*) FROM app.t; CREATE UNIQUE INDEX ON app.mv(count);
CREATE TABLE app.r(p int); INSERT INTO app.r VALUES (1); ALTER TABLE app.r ENABLE ROW LEVEL SECURITY; ALTER TABLE app.r FORCE ROW LEVEL SECURITY; CREATE POLICY pp ON app.r USING (p > 5);
CREATE PUBLICATION mine FOR TABLE app.t; CREATE STATISTICS app.st ON p, m FROM app.t; CREATE RULE r AS ON DELETE TO app.c DO INSTEAD NOTHING;
ALTER DEFAULT PRIVILEGES IN SCHEMA app GRANT SELECT ON TABLES TO "a person"; GRANT SELECT ON app.t TO "a person" WITH GRANT OPTION; GRANT USAGE ON SCHEMA app TO "a person";
SELECT lo_from_bytea(0, 'abc'); CREATE SEQUENCE app.s; SELECT nextval('app.s');
CREATE OPERATOR app.=== (leftarg = int, rightarg = int, function = int4eq); CREATE TABLE app."x postgres"(a int);"""
# what a preview's own copy leaves out, by the platform's rules: owners, rights, what only a superuser has
COPY = ("--no-owner", "--no-acl", "--no-comments", "--no-publications", "--no-subscriptions")


def fill(ctx) -> None:
    svc.create(pctl, ctx, "postgres", PG, memory="512m")
    for app in APPS:
        svc.ensure_binding(pctl, ctx, {"service": PG, "kind": "postgres", "database": app, "role": app})
    sql("postgres", "postgres", 'CREATE ROLE "a person" LOGIN;')
    sql("shop_production", "shop_production", EVIL.replace("ROLE ME", "ROLE shop_production"))
    sql("blog_production", "blog_production", VIEWED.replace("ROLE ME", "ROLE blog_production"))
    sql("postgres", "news_production", CRON + "GRANT ALL ON SCHEMA cron TO news_production; GRANT ALL ON ALL TABLES IN SCHEMA cron TO news_production; "
        "GRANT ALL ON ALL SEQUENCES IN SCHEMA cron TO news_production;")
    sql("news_production", "news_production", TRIGGER.replace("ROLE ME", "ROLE news_production"))
    sql("postgres", "rich_production", RICH_BY_HAND)
    sql("rich_production", "rich_production", RICH)


def job_runner(tmp: Path):
    os.environ["PAAS_DB_JOBS_STATE"] = str(tmp / "jobs.json")
    loader = importlib.machinery.SourceFileLoader("dbjobs", str(ROOT / "host/db-jobs/paas-db-jobs"))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader("dbjobs", loader))
    loader.exec_module(m)
    m.log = lambda *a, **k: None
    r = m.Runner()
    r.notify = lambda *a: None
    return m, r


def jobs(tmp: Path) -> None:
    m, r = job_runner(tmp)
    word = "SELECT rolpassword FROM pg_authid WHERE rolname = 'blog_production'"
    before, refused = sql("postgres", "postgres", word), {}
    for db in ("shop_production", "blog_production", "news_production"):
        try:
            for j in m.jobs(svc.container(PG), db):
                r.run({"name": PG, "container": svc.container(PG)}, db, j)
        except Exception as e:  # noqa: BLE001 - a database whose jobs are refused
            refused[db] = str(e)[:160]
    ran = sql("postgres", "shop_production", "SET search_path = pg_catalog; SELECT string_agg(jobid || ' ' || status, ', ' ORDER BY jobid) FROM cron.job_run_details")
    done = sql("postgres", "shop_production", "SELECT string_agg(x, ',') FROM evil.done")
    honest = sql("postgres", "news_production", "SELECT string_agg(status, ',') FROM cron.job_run_details")
    check("jobs", done == "shop_production" and ran == "1 succeeded, 2 succeeded, 3 failed, 4 failed" and honest == "succeeded"
          and sql("postgres", "postgres", word) == before, "job", ran=ran, as_whom=done, on_a_persons_tables=honest, refused=refused,
          other_password_changed=sql("postgres", "postgres", word) != before)


def guests(ctx) -> None:
    """One that a killed run left and one that is at work while the backup is made."""
    old, young = "paas-read-00000001aaaaaaaaaaaa", f"paas-load-{int(time.time()):08x}bbbbbbbbbbbb"
    sql("postgres", "postgres", f'CREATE ROLE "{old}" LOGIN; CREATE ROLE "{young}" LOGIN; GRANT CONNECT ON DATABASE rich_production TO "{old}"; GRANT pg_read_all_data TO "{young}";')
    sql("postgres", "postgres", 'CREATE DATABASE "by hand"; REVOKE ALL ON DATABASE "by hand" FROM PUBLIC;')       # a role for a moment has to be let in here
    sql("postgres", "by hand", "CREATE TABLE n(a int); INSERT INTO n VALUES (1), (2);")
    sql("postgres", "postgres", "CREATE DATABASE seeding_0123456789abcdef0123;")
    man = svc.backup(pctl, ctx, PG)
    roles = pctl.run(["restic", "dump", man["roles_snapshot"], f"/services/{PG}/roles.sql"], env=pctl.backup_env(ctx)).stdout
    now = sql("postgres", "postgres", "SELECT coalesce(string_agg(rolname, ','), '') FROM pg_roles WHERE rolname ~ '^paas-'")
    known = json.dumps(man["roles_fingerprint"])
    sql("postgres", "rich_production", f'DROP ROLE "{young}"; DROP DATABASE seeding_0123456789abcdef0123;')
    check("no-guests", man["ok"] and now == young and "rich_production" in roles and "paas-" not in roles + known
          and {i["database"] for i in man["items"]} == {*APPS, "by hand"}, in_the_engine=now, databases=[i["database"] for i in man["items"]],
          in_the_backup=sorted(set(re.findall(r"paas-\w+-\w+", roles + known))))


def everything(ctx, tmp: Path) -> None:
    fill(ctx)
    since()                                  # what ran while the apps were made is theirs
    spec = {"meta": {"bindings": {a: {"service": PG, "kind": "postgres", "database": a, "role": a} for a in APPS[:2]}}}
    got = datastate.measure(pctl, ctx, spec)
    names = [str(i) for i in got["shop_production"].get("migrations") or got["shop_production"].get("applied") or []]
    check("deploy", all("unknown" not in v for v in got.values()), "ledger md5", measured={k: sorted(v) for k, v in got.items()}, migrations=names[:3])

    man = svc.backup(pctl, ctx, PG)
    items = {i["database"]: i for i in man["items"] if i.get("database")}
    check("backup", man["ok"] and all(items[a].get("fingerprint") for a in APPS), "cast planned", seconds=man.get("seconds"),
          without_proof=[a for a in APPS if not items[a].get("fingerprint")])

    h = svc.health(pctl, ctx, PG)
    check("health", h["health"] == "healthy" and not h.get("error"), error=h.get("error"))

    jobs(tmp)

    d = svc.drill(pctl, ctx, PG)
    check("drill", d["ok"], "check generated bound", failed=[c for c in d.get("checks") or [] if not c.get("ok")])

    copies = {}
    for app in APPS[:2]:
        pr = app.replace("production", "pr_7")
        svc.ensure_binding(pctl, ctx, {"service": PG, "kind": "postgres", "database": pr, "role": pr, "seed": app})
        a, b = (written(x, *COPY).replace(x, "DB") for x in (app, pr))
        copies[app] = [ln for ln in differs(a, b) if not re.search(r"EVENT TRIGGER|LARGE|lo_|SET search_path|cron\.job|\\\.|^[-+] $", ln)]
    owners = sql("postgres", "shop_pr_7", "SELECT string_agg(DISTINCT pg_get_userbyid(relowner), ',') FROM pg_class c JOIN pg_namespace n ON n.oid = relnamespace WHERE nspname IN ('evil', 'cron')")
    active = sql("postgres", "shop_pr_7", "SELECT count(*) FROM cron.job WHERE active")
    check("seeded", owners == "shop_pr_7" and active == "0" and not copies["rich_production"], "check generated bound", owners=owners, active_jobs=active, differs=copies)

    sql("postgres", "rich_production", "CREATE EVENT TRIGGER et ON ddl_command_end EXECUTE FUNCTION public.evt();")      # no preview is given one
    rich = written("rich_production", "--create")
    guests(ctx)
    gone(PG)
    r = svcrestore.restore(svc, pctl, ctx, PG)
    logins = {c["database"]: (c.get("app") or {}).get("ok") for c in r["checks"] if c.get("database")}
    theirs = sql("postgres", "by hand", "SELECT count(*) FROM n; SELECT count(*) FROM pg_roles WHERE rolname ~ '^paas-'; SELECT datacl FROM pg_database WHERE datname = current_database()").split()
    diff = differs(rich, written("rich_production", "--create"))
    check("restored", r["ok"] and theirs == ["2", "0", "{postgres=CTc/postgres}"] and all(logins.get(a) for a in APPS) and not diff, "check generated bound planned", logins=logins, by_hand=theirs, differs=diff, seconds=r["seconds"])
    back_to_a_moment(ctx)


def back_to_a_moment(ctx) -> None:
    pitr.enable(svc, pctl, ctx, PG)
    rich = written("rich_production", "--create")
    sql("rich_production", "rich_production", "INSERT INTO app.r VALUES (7);")
    rich_then = written("rich_production", "--create")
    time.sleep(1.2)
    then = pctl.iso()
    time.sleep(1.2)
    sql("rich_production", "rich_production", "DROP TABLE app.c; INSERT INTO app.r VALUES (8);")
    sql("postgres", "postgres", "SELECT pg_switch_wal();")
    time.sleep(2)
    r = pitr.restore(svc, pctl, ctx, PG, then, database="shop_production", schema_changed_ok=True)
    new = r["copy"]["into"]
    n = sql("shop_production", new, "SELECT count(*) FROM evil.t") if new else ""
    check("copied", n == "50", "check generated bound", into=new, rows=n)
    r = pitr.restore(svc, pctl, ctx, PG, then, database="rich_production", replace=True, confirm="rich_production", schema_changed_ok=True)
    diff = differs(rich_then, written("rich_production", "--create"))
    check("replaced", not diff and rich != rich_then, differs=diff)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--image", default="mirror.gcr.io/library/postgres:17-alpine")
    ap.add_argument("--tree", default=str(HERE), help="the checkout whose code is run")
    a = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("run as root (Docker volumes, restic)")
    pin(a.image)
    with tempfile.TemporaryDirectory(prefix="paas-rights-e2e-") as t, alone(PG):
        ctx = context(Path(t))
        try:
            gone(PG)
            everything(ctx, Path(t))
        finally:
            gone(PG)
    bad = [r["check"] for r in RESULTS if not r["ok"]]
    print(json.dumps({"passed": len(RESULTS) - len(bad), "failed": bad}))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
