#!/usr/bin/env python3
"""MariaDB as a managed service, on a real Docker with the server's own commands (docs/services.md, docs/pitr.md, R15-72).

    sudo python3 tests/realistic/mariadb_e2e.py

The app is the engine's own image with a page in Perl that hands SQL to its client: it has the names WordPress knows (DB_HOST, DB_USER ...) and nothing
else. What a table holds is compared by the engine's own CHECKSUM TABLE, which the platform does not use.

  made         the engine runs as its own user on a read-only image, publishes nothing and is healthy; the doctor has nothing to say about it
  bound        an app goes live with a database and a login of its own, and with the names it asked for
  apart        another app in the same engine cannot see the first one's tables, and may not name its database
  proved       a backup, and a drill that says content, schema, roles, the app's login and the app's own checks
  lost         container, volume and network are gone: `pctl service restore` brings back every table, and the app goes on with its password
  archived     `pitr on`; a base backup taken while the app writes without pause, and no write is refused meanwhile
  moment       rows changed, a table dropped: `pitr restore --to` before that puts a copy beside the live database, the same to the last bit
  large        a transaction of 60 MB is replayed by an engine of 256 MB
  whole        `service restore --to MOMENT --replace`: the app has its tables again
  former       and a moment from before that restore is still to be had, from the archive that was set aside
  killed       the engine is killed while the app writes: every row that was confirmed is there, and in the log
  hole         a file of the log is gone: the status says so, a restore past it is refused in words, one from after it works
  copied       a second environment starts on a copy of the first one's data
  rehearsed    a release is tried on a copy of the data
  schema       a release that changed a table: the way back asks first
  exported     the files of `pctl export` make the same tables and the app's login in an engine that never heard of this platform
  resized      more memory, and the app is still served
  purged       without its apps the service goes with `delete --purge`, and nothing of it stays

One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import compose_import_e2e as ci  # noqa: E402
import pctl  # noqa: E402
import services  # noqa: E402

CHECKS, NAME, APP, OTHER = 18, "sqle2e", "sqlappe2e", "sqlothere2e"
REPO, ENGINE = "127.0.0.1:5000/shopdb-e2e", f"paas-svc-{NAME}"
check, ctl = ci.check, ci.ctl

PAGE = r"""
use strict; use IO::Socket::INET; $SIG{CHLD} = 'IGNORE'; $| = 1;
my $s = IO::Socket::INET->new(LocalPort => 8080, Listen => 64, ReuseAddr => 1) or die "$!";
while (my $c = $s->accept) {
  next if fork; $SIG{CHLD} = 'DEFAULT'; my $q = <$c>; while (<$c>) { last if /^\r?$/ }
  my ($p) = $q =~ m{^GET (\S*)}; my ($sql) = $p =~ /^\/sql\?(.*)$/;
  $sql = 'SELECT 1' unless defined $sql; $sql =~ s/\+/ /g; $sql =~ s/%([0-9A-Fa-f]{2})/chr hex $1/ge;
  my @c = ('mariadb', '--no-defaults', '-N', '-B', "-h$ENV{DB_HOST}", "-P$ENV{DB_PORT}", "-u$ENV{DB_USER}", '--skip-ssl', $ENV{DB_NAME}, '-e', $sql);
  $ENV{MYSQL_PWD} = $ENV{DB_PASSWORD}; open(my $o, '-|', 'sh', '-c', 'exec "$@" 2>&1', 'sh', @c); my $b = join '', <$o>; close $o; my $ok = $? == 0;
  print $c 'HTTP/1.1 ', ($ok ? '200 OK' : '503 No'), "\r\nContent-Length: ", length $b, "\r\nConnection: close\r\n\r\n$b"; close $c; exit;
}
"""


def sh(*cmd: str, ok: bool = True, **kw) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=600, **kw)
    if ok and r.returncode:
        raise RuntimeError(f"{' '.join(cmd[:5])}: {r.stderr.strip()[-300:]}")
    return r.stdout.strip()


def root(sql: str, db: str = "") -> str:
    return sh("docker", "exec", "-i", ENGINE, "mariadb", "--no-defaults", "--socket=/run/mysqld/mysqld.sock", "--user=root", "-N", "-B", *([db] if db else []), input=sql)


def asks(ctx, sql: str, app: str = APP) -> tuple[int, str]:
    """What the app's page says to this SQL, through the front door."""
    code, body = ci.page(ctx, app, "/sql?" + urllib.parse.quote_plus(sql))
    return code, body.strip()


def said(ctx, sql: str, app: str = APP) -> str:
    code, body = asks(ctx, sql, app)
    if code != 200:
        raise RuntimeError(f"{sql[:80]}: {code} {body[-300:]}")
    return body


def sums(db: str = f"{APP}_production") -> dict[str, str]:
    """Every table's own checksum, as the engine reads it row by row."""
    names = root("SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE'", db).split()
    return {n: root(f"CHECKSUM TABLE `{n}` EXTENDED", db).split("\t")[1] for n in names}


def moment() -> str:
    """A time with a second of nothing on both sides: a restore goes to whole seconds."""
    time.sleep(1.1)
    at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    time.sleep(1.1)
    return at


def told(*args: str) -> dict:
    r = subprocess.run(["pctl", "--json", *args], capture_output=True, text=True, timeout=900)
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {"error": (r.stdout + r.stderr)[-600:]}


def write(ctx, image: str, version: str, **apps: dict) -> None:
    """These apps in Git, and one pass of the timer that deploys them: what a unit may not do shows only there."""
    def edit(repo: Path) -> None:
        for app, more in apps.items():
            d = repo / "apps" / app
            d.mkdir(parents=True, exist_ok=True)
            health = {"test": ["CMD", "bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8080 && printf 'GET / HTTP/1.0\\r\\n\\r\\n' >&3 && grep -q '200 OK' <&3"],
                      "interval": "15s", "start_interval": "1s", "start_period": "20s", "timeout": "5s", "retries": 3}
            web = {"image": image, "user": "10001:10001", "read_only": True, "tmpfs": ["/tmp:size=1m", "/var/lib/mysql:size=1m"], "entrypoint": ["perl", "-e", PAGE.replace("$", "$$")], "healthcheck": health,
                   "environment": {"VERSION": version}}
            (d / "compose.yaml").write_text(json.dumps({"services": {"web": web}}))
            bind = "".join(f"{k} = {v if isinstance(v, str) and v[:1] == '{' else json.dumps(v)}\n" for k, v in
                           {"service": NAME, "kind": "mariadb", "inject": "env",
                            "outputs": '{host = "DB_HOST", port = "DB_PORT", user = "DB_USER", password = "DB_PASSWORD", database = "DB_NAME"}', **more.get("bind", {})}.items())
            hosts = "".join(f'[env.{e}]\nhosts = ["{app}{"" if e == "production" else "-" + e}.{ctx.p["domain"]}"]\n{extra}\n'
                            for e, extra in {"production": "", **more.get("envs", {})}.items())
            (d / "paas.toml").write_text(f'name = "{app}"\nroute_service = "web"\nport = 8080\nhealth_path = "/"\n\n[defaults]\nmemory = "96m"\ncpus = 1.0\npids = 200\n\n'
                                         f'[bindings.DATABASE_URL]\n{bind}\n{hosts}\n{more.get("rest", "")}')
    ci.commit(ctx, f"{version}: {' and '.join(apps)}", edit)
    ci.a_pass()


def release(ctx, app: str = APP, env: str = "production") -> str | None:
    return (ctx.active(app, env) or {}).get("release")


FILL = ("CREATE TABLE notes (id INT AUTO_INCREMENT PRIMARY KEY, word VARCHAR(80) NOT NULL, price DECIMAL(9,2), at TIMESTAMP(3) DEFAULT CURRENT_TIMESTAMP(3), doc JSON, raw VARBINARY(64), "
        "KEY by_word (word)); INSERT INTO notes (word, price, doc, raw) SELECT CONCAT('wörd 😀 ', seq), seq / 7, JSON_OBJECT('n', seq), RANDOM_BYTES(40) FROM seq_1_to_20000; "
        "CREATE TABLE parts (note INT NOT NULL, n INT NOT NULL, PRIMARY KEY (note, n), FOREIGN KEY (note) REFERENCES notes (id) ON DELETE CASCADE); "
        "INSERT INTO parts SELECT id, 1 FROM notes WHERE id % 3 = 0; CREATE VIEW dear AS SELECT id, word FROM notes WHERE price > 2000; "
        "CREATE TRIGGER trim_it BEFORE INSERT ON notes FOR EACH ROW SET NEW.word = TRIM(NEW.word)")


class Writer(threading.Thread):
    """The app adds a row again and again, and writes down which it was told are in."""

    def __init__(self, ctx):
        super().__init__(daemon=True)
        self.ctx, self.sure, self.refused, self.on = ctx, [], [], True
        said(ctx, "CREATE TABLE IF NOT EXISTS steps (n INT PRIMARY KEY)")
        self.n = int(said(ctx, "SELECT COALESCE(MAX(n), 0) FROM steps"))
        self.start()

    def run(self) -> None:
        while self.on:
            self.n += 1
            with contextlib.suppress(OSError):
                code, body = asks(self.ctx, f"INSERT INTO steps VALUES ({self.n})")
                (self.sure if code == 200 else self.refused).append(self.n)

    def ends(self) -> None:
        self.on = False
        self.join(30)


def first_steps(ctx, image: str) -> None:
    ill = lambda: [f for f in (lambda d: d if isinstance(d, list) else d.get("findings") or [])(told("doctor")) if f.get("severity") in ("high", "critical")]
    before = {f.get("title") for f in ill()}
    rc, out = ctl("service", "create", "mariadb", NAME, "--memory", "256m")
    c = json.loads(sh("docker", "inspect", ENGINE))[0]
    seen, findings = told("service", "show", NAME), [f for f in ill() if f.get("title") not in before]
    check("made", rc == 0 and c["Config"]["User"] == "10080:10080" and c["HostConfig"]["ReadonlyRootfs"] and not c["HostConfig"]["PortBindings"] and seen.get("health") == "healthy"
          and seen.get("version", "").startswith("12.3") and not findings, rc=rc, out=out[-400:], seen=seen, findings=findings)
    write(ctx, image, "v1", **{APP: {"bind": {"checks": ["SELECT COUNT(*) >= 20000 FROM notes"]}}})
    if not release(ctx):
        raise RuntimeError("the app does not run: " + sh("journalctl", "-u", "paas-reconcile.service", "-n", "30", "--no-pager", "-o", "cat")[-1800:])
    said(ctx, FILL)
    env = dict(x.split("=", 1) for x in json.loads(sh("docker", "inspect", "-f", "{{json .Config.Env}}", ci.container(ctx, APP, "web"))) if "=" in x)
    who = said(ctx, "SELECT CURRENT_USER(), DATABASE(), (SELECT COUNT(*) FROM notes)").split("\t")
    check("bound", who == [f"{APP}_production@%", f"{APP}_production", "20000"] and env["DATABASE_URL"] == f"mysql://{env['DB_USER']}:{env['DB_PASSWORD']}@{env['DB_HOST']}:3306/{env['DB_NAME']}",
          who=who, names=sorted(k for k in env if k.startswith("D")))
    write(ctx, image, "v1", **{OTHER: {}})
    there = said(ctx, "SHOW DATABASES", OTHER).split("\n")
    peeks = [asks(ctx, q, OTHER) for q in (f"SELECT COUNT(*) FROM {APP}_production.notes", f"CREATE TABLE {APP}_production.x (a INT)", "SELECT COUNT(*) FROM mysql.global_priv",
                                           "SELECT LOAD_FILE('/etc/passwd') IS NULL OR 1/0", "SET GLOBAL max_connections = 1")]
    before = release(ctx, OTHER)
    write(ctx, image, "v2", **{OTHER: {"bind": {"database": APP}}})
    check("apart", sorted(there) == ["information_schema", f"{OTHER}_production"] and [c for c, _ in peeks] == [503, 503, 503, 200, 503] and release(ctx, OTHER) == before
          and said(ctx, "SELECT DATABASE()", OTHER) == f"{OTHER}_production", there=there, peeks=peeks)
    write(ctx, image, "v1", **{OTHER: {}})


def kept(ctx) -> None:
    (rc, out), was = ctl("service", "backup", NAME), sums()
    drill = told("service", "drill", NAME)
    want = {"content", "schema", "roles", "app-login", "app-checks"}
    check("proved", rc == 0 and drill.get("ok") is True and want <= set(drill.get("proved") or []), rc=rc, out=out[-300:], drill=json.dumps(drill)[-1200:])
    sh("docker", "rm", "-f", ENGINE)
    sh("docker", "volume", "rm", f"{ENGINE}-data" if f"{ENGINE}-data" in sh("docker", "volume", "ls", "-q").split() else services.load(ctx, NAME)["volume"])
    try:
        refused = asks(ctx, "SELECT 1")[0]
    except OSError:                    # nothing answers at that address any more, not even with a no
        refused = 503
    rc, out = ctl("service", "restore", NAME)
    now = sums()
    code, body = asks(ctx, "SELECT COUNT(*) FROM dear")
    said(ctx, "INSERT INTO notes (word) VALUES ('  after  ')")
    check("lost", refused == 503 and rc == 0 and now == was and code == 200 and said(ctx, "SELECT word, id > 20000 FROM notes ORDER BY id DESC LIMIT 1") == "after\t1", rc=rc, out=out[-600:],
          was=was, now=now, code=code, body=body)


def moments_of_it(ctx) -> None:
    w = Writer(ctx)
    rc, out = ctl("service", "pitr", NAME, "on", "--keep-days", "3")          # the engine starts again with its log
    refused = len(w.refused)
    while len(w.sure) < 20:
        time.sleep(0.2)
    rc2, out2 = ctl("service", "pitr", NAME, "base")
    w.ends()
    st = told("service", "pitr", NAME)
    check("archived", rc == rc2 == 0 and len(w.refused) == refused and st.get("writing") is True and st["window"]["bases"] == 2 and not st["findings"],
          out=(out + out2)[-500:], refused=w.refused[-5:], st=json.dumps(st)[-600:])
    good, at = sums(), moment()
    said(ctx, "UPDATE notes SET price = 0; DELETE FROM parts; DROP TABLE steps")
    bad = sums()
    got = told("service", "pitr", NAME, "restore", "--to", at, "--database", f"{APP}_production")
    copy = (got.get("copy") or {}).get("into") or "none"
    beside = sums(copy) if copy != "none" else {}
    reads = asks(ctx, f"SELECT COUNT(*) FROM {copy}.notes")
    rc, out = ctl("service", "pitr", NAME, "drop", copy, "--confirm", copy)
    check("moment", beside == good and sums() == bad != good and reads == (200, "20001") and rc == 0 and copy not in root("SHOW DATABASES").split(), got=json.dumps(got)[-700:], good=good,
          beside=beside, reads=reads, out=out[-300:])
    said(ctx, "CREATE TABLE large (id INT PRIMARY KEY, b VARBINARY(1100)); INSERT INTO large SELECT seq, RANDOM_BYTES(1000) FROM seq_1_to_60000")
    large, then = sums(), moment()
    t0 = time.monotonic()
    got = told("service", "pitr", NAME, "restore", "--to", then)
    check("large", got.get("ok") is True and got["databases"][f"{APP}_production"]["rows"] >= 80001, got=json.dumps(got)[-700:], seconds=round(time.monotonic() - t0, 1))
    rc, out = ctl("service", "restore", NAME, "--to", at, "--replace", "--confirm", NAME)
    now = sums()
    check("whole", rc == 0 and now == good and said(ctx, "SELECT COUNT(*) FROM parts") == str(20000 // 3), rc=rc, out=out[-700:], good=good, now=now)
    got = told("service", "pitr", NAME, "restore", "--to", then, "--database", f"{APP}_production")
    copy = (got.get("copy") or {}).get("into") or "none"
    check("former", bool(got.get("archive")) and copy != "none" and sums(copy) == large, got=json.dumps(got)[-700:])
    ctl("service", "pitr", NAME, "drop", copy, "--confirm", copy)


def odd_moments(ctx) -> None:
    w = Writer(ctx)
    while len(w.sure) < 20:
        time.sleep(0.2)
    was = sh("docker", "inspect", "-f", "{{.State.Pid}}", ENGINE)
    os.kill(int(was), 9)
    n = len(w.sure)
    end = time.monotonic() + 60
    while len(w.sure) < n + 20 and time.monotonic() < end:
        time.sleep(0.2)
    w.ends()
    there = {int(x) for x in root("SELECT n FROM steps", f"{APP}_production").split()}
    now, at = sums(), moment()
    got = told("service", "pitr", NAME, "restore", "--to", at, "--database", f"{APP}_production")
    copy = (got.get("copy") or {}).get("into") or "none"
    check("killed", len(w.sure) >= n + 20 and set(w.sure) <= there and copy != "none" and sums(copy) == now, sure=len(w.sure), missing=sorted(set(w.sure) - there)[:5],
          refused=len(w.refused), got=json.dumps(got)[-500:])
    ctl("service", "pitr", NAME, "drop", copy, "--confirm", copy)
    svc = services.load(ctx, NAME)
    log = Path(json.loads(sh("docker", "volume", "inspect", f"paas-svc-{NAME}-wal"))[0]["Mountpoint"]) / "archive"
    for i in range(3):
        said(ctx, f"INSERT INTO steps VALUES ({10**6 + i})")
        root("FLUSH BINARY LOGS")
    late = moment()
    names = sorted(p.name for p in log.iterdir() if p.name[4:].isdigit())
    os.rename(log / names[-3], log.parent / "away")
    st = told("service", "pitr", NAME)
    rc, past = ctl("service", "pitr", NAME, "restore", "--to", late)
    before = told("service", "pitr", NAME, "restore", "--to", at)
    os.rename(log.parent / "away", log / names[-3])
    healed = told("service", "pitr", NAME)
    check("hole", any("missing" in json.dumps(f) for f in st.get("findings") or []) and rc == 1 and "Traceback" not in past and before.get("ok") is True and not healed["findings"],
          st=json.dumps(st)[-600:], rc=rc, past=past[-300:], before=json.dumps(before)[-300:], kind=svc["kind"])


def releases(ctx, image: str) -> None:
    now = sums()
    write(ctx, image, "v1", **{APP: {"bind": {"checks": ["SELECT COUNT(*) >= 20000 FROM notes"]}, "envs": {"staging": 'seed = "production"\n'}}})
    copy = sums(f"{APP}_staging") if release(ctx, APP, "staging") else {}
    check("copied", copy == now and root(f"SELECT COUNT(*) FROM information_schema.TABLE_PRIVILEGES WHERE GRANTEE LIKE '%staging%' AND TABLE_SCHEMA = '{APP}_production'") == "0", copy=copy, now=now,
          said=sh("journalctl", "-u", "paas-reconcile.service", "-n", "12", "--no-pager", "-o", "cat")[-900:] if copy != now else "")
    v1 = release(ctx)
    write(ctx, image, "v2", **{APP: {"rest": '[rehearsal]\npaths = ["/sql?SELECT+COUNT(*)+FROM+notes"]\n'}})
    got = told("rehearse", APP, "production", v1 or "")
    check("rehearsed", got.get("verdict") == "safe" and sums() == now, got=json.dumps(got)[-900:])
    said(ctx, "ALTER TABLE notes ADD COLUMN extra INT")
    v2 = release(ctx)
    rc, out = ctl("rollback", APP, "production", "--to", v1 or "")
    held = release(ctx) == v2
    rc2, out2 = ctl("rollback", APP, "production", "--to", v1 or "", "--schema-changed-ok")
    check("schema", v1 != v2 and rc != 0 and held and "tables and columns" in out and rc2 == 0 and release(ctx) == v1, rc=rc, out=out[-500:], out2=out2[-300:])


def taken_away(image: str) -> None:
    """The export's files in an engine that never heard of this platform."""
    now, plain = sums(), f"{NAME}-plain"
    with tempfile.TemporaryDirectory(dir="/var/lib") as t:
        rc, out = ctl("export", "--to", f"{t}/out", "--no-volumes")
        files = Path(t, "out", "services", NAME)
        there, logins = {}, ""
        try:
            sh("docker", "run", "-d", "--name", plain, "--network", "none", "-e", "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1", image)
            asked = ["docker", "exec", "-i", plain, "mariadb", "-uroot", "-h127.0.0.1", "-N", "-B"]
            for _ in range(60):
                time.sleep(1)
                if subprocess.run(asked, input="SELECT 1", capture_output=True, text=True).returncode == 0:
                    break
            for f in (f"{APP}_production.sql", "users.sql"):
                with open(files / f) as text:
                    subprocess.run(asked, stdin=text, check=True, capture_output=True, timeout=300)
            for n in now:
                there[n] = sh(*asked, input=f"CHECKSUM TABLE `{APP}_production`.`{n}` EXTENDED").split("\t")[1]
            logins = sh(*asked, input=f"SHOW GRANTS FOR '{APP}_production'@'%'")
        except (OSError, RuntimeError, subprocess.SubprocessError) as e:
            out += f"; {e}"
        finally:
            subprocess.run(["docker", "rm", "-f", "-v", plain], capture_output=True)
    check("exported", rc == 0 and there == now and "ALL PRIVILEGES" in logins, rc=rc, out=out[-600:], there=there, now=now)


def the_end(ctx) -> None:
    rc, out = ctl("service", "resize", NAME, "--memory", "320m")
    code, body = asks(ctx, "SELECT COUNT(*) FROM notes")
    limit = sh("docker", "inspect", "-f", "{{.HostConfig.Memory}}", ENGINE)
    unnamed = [v for v in sh("docker", "inspect", "-f", "{{range .Mounts}}{{.Name}} {{end}}", ENGINE).split() if re.fullmatch("[0-9a-f]{64}", v)]      # R15-88
    check("resized", rc == 0 and code == 200 and limit == str(320 << 20) and not unnamed, rc=rc, out=out[-300:], code=code, body=body, limit=limit, unnamed=unnamed)
    away(ctx, apps_only=True)
    ctl("service", "backup", NAME)
    held, said_so = ctl("service", "delete", NAME, "--confirm", NAME, "--purge")      # what the restore put aside is in no backup
    unkept()
    rc, out = ctl("service", "delete", NAME, "--confirm", NAME, "--purge")
    left = [x for x in sh("docker", "ps", "-a", "--format", "{{.Names}}").split() + sh("docker", "volume", "ls", "-q").split() + sh("docker", "network", "ls", "--format", "{{.Name}}").split() if NAME in x]
    check("purged", held == 1 and "is still kept" in said_so and rc == 0 and not left and services.load(ctx, NAME) is None, rc=rc, out=out[-300:], left=left)


BACKUPS, KEY, HERE = Path("/etc/paas/backup.env"), Path("/etc/paas/keys/mariadb-e2e.pass"), Path("/var/lib/paas-mariadb-e2e")


def backups(on: bool) -> bool:
    """A repository of this test's own, on a server that has no backups yet."""
    if on:
        if BACKUPS.exists():
            return False
        HERE.mkdir(mode=0o700)
        for path, text in ((KEY, secrets.token_hex(24) + "\n"), (BACKUPS, f"RESTIC_REPOSITORY={HERE}/repo\nRESTIC_PASSWORD_FILE={KEY}\n")):
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            path.write_text(text)
        return True
    if KEY.exists():
        BACKUPS.unlink()
        KEY.unlink()
        shutil.rmtree(HERE)
    return False


def unkept() -> None:
    for v in sh("docker", "volume", "ls", "-q", "--filter", f"name={ENGINE}-data-before-").split():
        sh("docker", "volume", "rm", v)


def away(ctx, apps_only: bool = False) -> None:
    with contextlib.suppress(Exception):
        ctl("destroy", APP, "staging", "--purge-volumes", "--yes")
    ci.away(ctx, APP, OTHER)
    if not apps_only and services.load(ctx, NAME):
        ctl("service", "backup", NAME)
        unkept()
        rc, out = ctl("service", "delete", NAME, "--confirm", NAME, "--purge")
        if rc:
            print(f"{NAME} stays: {out[-300:]}", file=sys.stderr)


def main() -> int:
    a = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    a.add_argument("--stay", action="store_true", help="leave what was made")
    args = a.parse_args()
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    os.umask(0o022)
    ctx = pctl.Ctx()
    try:
        if services.load(ctx, NAME):                     # an earlier run that was to stay
            away(ctx)
        backups(True)
        image = ci.own_copy(REPO, services.CATALOG["mariadb"]["image"].replace("docker.io/", "mirror.gcr.io/"))
        first_steps(ctx, image)
        kept(ctx)
        moments_of_it(ctx)
        odd_moments(ctx)
        releases(ctx, image)
        taken_away(image)
        the_end(ctx)
    except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
        check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
    finally:
        if not args.stay:
            away(ctx)
            backups(False)
    failed = [r["check"] for r in ci.RESULTS if not r["ok"]]
    print(f"MariaDB: {len(ci.RESULTS) - len(failed)} of {len(ci.RESULTS)} passed" + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(ci.RESULTS) < CHECKS else 0


if __name__ == "__main__":
    sys.exit(main())
