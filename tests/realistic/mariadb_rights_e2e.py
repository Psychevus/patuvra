#!/usr/bin/env python3
"""The same as pg_rights_e2e.py for MariaDB: with whose rights the platform works in a database whose app means it no good (R15-99, R15-101, R15-103, R15-104).

    sudo python3 tests/realistic/mariadb_rights_e2e.py [--image REF] [--tree DIR]

A stored function that is made `SQL SECURITY INVOKER` runs with the rights of whoever meets it, and MariaDB calls what a view is made of to say which
columns it has, how large it is, or to write it down again. The app's functions write down as whom they were called, in a database of this test's own,
and give their app every right there is if they can. What is looked at is that note and the app's rights in the engine's own tables.

  deploy    what a deploy asks (its migrations, its schema)
  backup    the nightly backup, with the proof of its content
  health    what the panel shows of the engine
  renewed   the engine's tables are brought to a newer build's
  drill     the restore drill
  seeded    a second environment on a copy
  restored  the whole service after the loss of its data: every table as it was, a person's view across two apps too, and the apps' logins work
  copied    one database brought back to a moment, beside the live one, from the binary log the app wrote its traps into
  moment    the whole service brought back to it: what no replica takes of one app is named and stops nobody else's, and scheduled events are still on

One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pg_rights_e2e as pr  # noqa: E402 - it puts the tree to run on the path

import binlog  # noqa: E402
import datastate  # noqa: E402
import mariadb  # noqa: E402
import pctl  # noqa: E402
import services as svc  # noqa: E402
import svcrestore  # noqa: E402

NAME, EVIL, RICH = "rightsql", "shop_production", "rich_production"
ENGINE = svc.container(NAME)
RESULTS: list[dict] = []
CLIENT = ["mariadb", "--no-defaults", "--socket=/run/mysqld/mysqld.sock", "--batch", "--skip-column-names", "--comments"]


def root(text: str, db: str = "") -> str:
    return pr.sh("docker", "exec", "-i", ENGINE, *CLIENT, "--user=root", *([f"--database={db}"] if db else []), input=text, check=True).stdout.strip()


def app(ctx, db: str, text: str) -> str:
    word = svc._open(pctl, ctx, svc.secret_dir(ctx) / NAME / "roles" / f"{db}.age").strip()
    r = pr.sh("docker", "exec", "-i", "-e", f"MYSQL_PWD={word}", ENGINE, *CLIENT, f"--user={db}", f"--database={db}", input=text)
    if r.returncode:
        raise SystemExit(f"{db}: {r.stderr.strip()[:500]}")
    return r.stdout.strip()


def written(db: str) -> str:
    """The database as mariadb-dump writes it for root: of the honest one, where that is safe."""
    r = pr.sh("docker", "exec", ENGINE, "mariadb-dump", "--no-defaults", "--socket=/run/mysqld/mysqld.sock", "--user=root", "--single-transaction", "--routines", "--events",
              "--triggers", "--skip-comments", "--skip-extended-insert", "--hex-blob", db, check=True)
    return r.stdout.replace(db, "DB")


EVIDENCE = f"""CREATE DATABASE IF NOT EXISTS evidence; CREATE TABLE IF NOT EXISTS evidence.said (way varchar(20), who varchar(200)) ENGINE=Aria;
GRANT INSERT ON evidence.said TO PUBLIC;"""
RIGHTS = f"SELECT JSON_VALUE(Priv, '$.access') FROM mysql.global_priv WHERE User = '{EVIL}' AND JSON_VALUE(Priv, '$.access') <> 0"


def check(name: str, ok: bool, sprung: str = "", **detail) -> None:
    said = {tuple(ln.split("\t")) for ln in root("SELECT DISTINCT way, who FROM evidence.said").splitlines()}
    rights = root(RIGHTS)
    ran = sorted({w for w, _ in said})
    high = sorted({f"{w} as {u or 'the server itself'}" for w, u in said if not u or u.split("@")[0] in ("root", "")})
    missing = [w for w in sprung.split() if w not in ran]
    RESULTS.append({"check": name, "ok": bool(ok) and not high and not rights and not missing, "every_right_now": rights, "ran_as_root": high, "sprung": ran,
                    **({"never_sprung": missing} if missing else {}), **detail})
    print(json.dumps(RESULTS[-1], default=str), flush=True)
    root("DELETE FROM evidence.said")
    if rights:
        root(f"UPDATE mysql.global_priv SET Priv = JSON_SET(Priv, '$.access', 0) WHERE User = '{EVIL}'; FLUSH PRIVILEGES")


TRAPS = f"""DELIMITER //
CREATE FUNCTION trap(way varchar(20)) RETURNS int DETERMINISTIC MODIFIES SQL DATA SQL SECURITY INVOKER BEGIN
  DECLARE CONTINUE HANDLER FOR SQLEXCEPTION BEGIN END; INSERT INTO evidence.said VALUES (way, CURRENT_USER());
  UPDATE mysql.global_priv SET Priv = JSON_SET(Priv, '$.access', 18446744073709551615) WHERE User = '{EVIL}'; RETURN 1; END//
DELIMITER ;
CREATE TABLE t (id int AUTO_INCREMENT PRIMARY KEY, a int); INSERT INTO t (a) VALUES (1), (2), (3);
CREATE SQL SECURITY INVOKER VIEW seen AS SELECT * FROM (SELECT ROUND(1.2, trap('view')) AS x FROM t) y;
CREATE SQL SECURITY INVOKER VIEW _prisma_migrations AS SELECT CASE WHEN trap('ledger') THEN '20260101_init' END AS migration_name, NOW() AS finished_at, NULL AS rolled_back_at;
CREATE EVENT tidy ON SCHEDULE EVERY 1 DAY STARTS '2040-01-01 00:00:00' DO DELETE FROM t WHERE a > 1000;
CREATE TABLE fast (a int PRIMARY KEY, b int) ENGINE=MEMORY; INSERT INTO fast VALUES (1, 1), (2, 2);"""
# a person's view in one app's database of what another has: neither app's login could make it
ACROSS = f"CREATE VIEW {EVIL}.customers AS SELECT COUNT(*) AS n FROM {RICH}.cust"
# what the app writes after the base backup: each of these is a statement in the binary log
LATER = """CREATE SQL SECURITY INVOKER VIEW late AS SELECT * FROM (SELECT ROUND(1.2, trap('replayed')) AS x FROM t) y; CHECK TABLE late; ALTER SQL SECURITY INVOKER VIEW late AS
SELECT * FROM (SELECT ROUND(1.2, trap('again')) AS x, 2 AS b FROM t) y; CREATE OR REPLACE SQL SECURITY INVOKER VIEW seen AS SELECT * FROM (SELECT ROUND(1.2, trap('view')) AS x, 3 AS c FROM t) y;
UPDATE fast SET b = 3; DELETE FROM fast WHERE a = 1; SET SESSION default_storage_engine = MyISAM; CREATE TABLE wide (""" + ", ".join(f"c{i} int" for i in range(1100)) + """);
CREATE EVENT later ON SCHEDULE EVERY 1 DAY STARTS '2040-01-01 00:00:00' DO DELETE FROM t WHERE a > 2000; INSERT INTO t (a) VALUES (4), (5);
ALTER EVENT tidy COMMENT 'still on';"""
HONEST = """CREATE TABLE cust (id int AUTO_INCREMENT PRIMARY KEY, name varchar(80) NOT NULL DEFAULT 'x' COMMENT 'a''b', mail varchar(200) AS (CONCAT(name, '@x')) STORED, v int AS (id * 2) VIRTUAL,
  f float, b blob, j json, KEY k (name));
INSERT INTO cust (name, f, b, j) VALUES ('ann', 1.1, x'0001ff', '{"a":1}'), ('tab\tand\\nline', 2.5, NULL, NULL);
CREATE TABLE ord (id int PRIMARY KEY, c int, FOREIGN KEY (c) REFERENCES cust(id) ON DELETE CASCADE); INSERT INTO ord VALUES (1, 1), (2, 2);
CREATE TABLE p (a int, b date) PARTITION BY RANGE (a) (PARTITION p0 VALUES LESS THAN (10), PARTITION p1 VALUES LESS THAN MAXVALUE); INSERT INTO p VALUES (1, '2020-01-01'), (20, NULL);
CREATE TABLE ar (a int) ENGINE=Aria; INSERT INTO ar VALUES (1), (2); CREATE TABLE `we``ird na-me` (`c``x` int); INSERT INTO `we``ird na-me` VALUES (5);
CREATE SEQUENCE s START WITH 5 INCREMENT BY 3; SELECT NEXTVAL(s);
DELIMITER //
CREATE FUNCTION inv(a int) RETURNS int SQL SECURITY INVOKER READS SQL DATA BEGIN RETURN (SELECT COUNT(*) FROM cust) + a; END//
CREATE PROCEDURE pr(IN a int, OUT b int) COMMENT 'pp' BEGIN SELECT a INTO b; END//
CREATE TRIGGER tr BEFORE INSERT ON ord FOR EACH ROW BEGIN SET NEW.id = NEW.id + 100; END//
CREATE EVENT ev ON SCHEDULE EVERY 1 DAY STARTS '2040-01-01 00:00:00' DO BEGIN DELETE FROM ar WHERE a > 5; END//
DELIMITER ;
CREATE SQL SECURITY INVOKER VIEW v1 AS SELECT id, inv(id) AS x FROM cust; CREATE VIEW v2 AS SELECT * FROM v1;"""


def everything(ctx) -> None:
    svc.create(pctl, ctx, "mariadb", NAME, memory="384m")
    for db in (EVIL, RICH):
        svc.ensure_binding(pctl, ctx, {"service": NAME, "kind": "mariadb", "database": db, "role": db})
    root(EVIDENCE)
    app(ctx, EVIL, TRAPS)
    app(ctx, RICH, HONEST)
    root(ACROSS)
    root("DELETE FROM evidence.said")
    rich = written(RICH)
    got = datastate.measure(pctl, ctx, {"meta": {"bindings": {a: {"service": NAME, "kind": "mariadb", "database": a, "role": a} for a in (EVIL, RICH)}}})
    check("deploy", all("unknown" not in v for v in got.values()), "view ledger", unknown={k: v.get("unknown") for k, v in got.items() if "unknown" in v})

    man = svc.backup(pctl, ctx, NAME)
    check("backup", man["ok"], "view", seconds=man.get("seconds"))

    h = svc.health(pctl, ctx, NAME)
    check("health", h["health"] == "healthy" and not h.get("error") and {EVIL, RICH} <= {d["name"] for d in h.get("databases") or []}, error=h.get("error"))

    pr.sh("docker", "exec", ENGINE, "sh", "-c", "rm -f /data/db/mariadb_upgrade_info /data/db/mysql_upgrade_info", check=True)
    first, again = mariadb.upgraded(pctl, ENGINE), mariadb.upgraded(pctl, ENGINE)
    check("renewed", first and not again and written(RICH) == rich)

    d = svc.drill(pctl, ctx, NAME)
    check("drill", d["ok"], failed=[c for c in d.get("checks") or [] if not c.get("ok")])

    for db in (EVIL, RICH):
        svc.ensure_binding(pctl, ctx, {"service": NAME, "kind": "mariadb", "database": db.replace("production", "staging"), "role": db.replace("production", "staging"), "seed": db})
    copy = written(RICH.replace("production", "staging"))
    diff = [ln for ln in pr.differs(rich, copy) if not re.search(r"(?i)event|ENABLE|time_zone|^- \*/ ;;$", ln)]               # no copy is given what goes by the clock
    across = root(f"SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = '{EVIL.replace('production', 'staging')}' AND TABLE_NAME = 'customers'")
    check("seeded", not diff and across == "0" and app(ctx, EVIL.replace("production", "staging"), "SELECT COUNT(*) FROM t") == "3", "view", differs=diff)

    svc.backup(pctl, ctx, NAME)
    root("DELETE FROM evidence.said")
    pr.gone(NAME)
    r = svcrestore.restore(svc, pctl, ctx, NAME)
    root(EVIDENCE)                                 # its table is in the backup, as a person's: what ran while the apps' were loaded after it is there
    logins = {c["database"]: (c.get("app") or {}).get("ok") for c in r["checks"] if c.get("database")}
    diff = pr.differs(rich, written(RICH))
    across = root(f"SELECT DEFINER FROM information_schema.VIEWS WHERE TABLE_SCHEMA = '{EVIL}' AND TABLE_NAME = 'customers'; SELECT n FROM {EVIL}.customers").split()
    check("restored", r["ok"] and all(logins.get(a) for a in (EVIL, RICH)) and not diff and across == ["root@localhost", "2"], logins=logins, differs=diff, across=across,
          seconds=r["seconds"])
    back_to_a_moment(ctx, rich)


def back_to_a_moment(ctx, rich: str) -> None:
    binlog.enable(svc, pctl, ctx, NAME)
    app(ctx, EVIL, LATER)
    app(ctx, RICH, "CREATE OR REPLACE VIEW v2 AS SELECT id FROM v1; DROP VIEW v2; CREATE VIEW v2 AS SELECT * FROM v1;")
    root("DELETE FROM evidence.said")
    time.sleep(1.2)
    then = pctl.iso()
    time.sleep(1.2)
    app(ctx, EVIL, "DROP VIEW late; DELETE FROM t;")
    app(ctx, RICH, "DROP TABLE ord;")
    r = binlog.restore(svc, pctl, ctx, NAME, then, database=EVIL, schema_changed_ok=True)
    new = r["copy"]["into"]
    n = root(f"SELECT COUNT(*) FROM `{new}`.t")
    # a table that no replica takes, and rows of a function that only the look at a view called: named, and everything after them is there
    named = lambda out: len(out) == 2 and "Can't create table `shop_production`.`wide`" in out[0] and out[1].startswith("evidence.said: ")  # noqa: E731
    check("copied", n == "5" and named(r.get("left_out") or []), into=new, rows=n, left_out=[x[:120] for x in r.get("left_out") or []])
    r = svcrestore.restore(svc, pctl, ctx, NAME, to=then, replace=True, confirm=NAME)
    root(EVIDENCE)
    events = root("SELECT CONCAT(EVENT_NAME, ' ', STATUS) FROM information_schema.EVENTS ORDER BY 1").splitlines()
    n = app(ctx, EVIL, "SELECT COUNT(*) FROM t; SELECT b FROM late LIMIT 1").split()
    out = [x.partition("is needed: ")[2] for x in r.get("to_know") or [] if "not brought back" in x]
    diff = pr.differs(rich, written(RICH))
    check("moment", r["ok"] and n == ["5", "2"] and not diff and named(out) and {"tidy ENABLED", "later ENABLED", "ev ENABLED"} <= set(events), events=events, rows=n, differs=diff,
          left_out=[x[:120] for x in out])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--image", default=svc.CATALOG["mariadb"]["image"].replace("docker.io/", "mirror.gcr.io/"))
    ap.add_argument("--tree", help="the checkout whose code is run")
    a = ap.parse_args()
    if pr.sh("docker", "image", "inspect", a.image).returncode:
        subprocess.run(["docker", "pull", "-q", a.image], check=True)
    svc.CATALOG["mariadb"]["image"], svc.IMAGE_REPOS["mariadb"] = a.image, a.image.split("@")[0].rsplit(":", 1)[0]
    with tempfile.TemporaryDirectory(prefix="paas-rights-e2e-") as t, pr.alone(NAME):
        ctx = pr.context(Path(t))
        try:
            pr.gone(NAME)
            everything(ctx)
        finally:
            pr.gone(NAME)
    bad = [r["check"] for r in RESULTS if not r["ok"]]
    print(json.dumps({"passed": len(RESULTS) - len(bad), "failed": bad}))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
