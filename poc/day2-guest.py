#!/usr/bin/env python3
"""What happens to an installation after its first day, on the real thing: Docker, systemd, PostgreSQL, Valkey, restic.

    sudo python3 -I poc/day2-guest.py CASE...        (poc/upgrade-test-guest.sh runs each as a step)

  rollback   a person goes back to the previous release: reconcile keeps it there, until they end it
  order      an image that staging rejected never reaches production
  data       a crash loop of an app with its database in a volume waits for a person; a declared one goes back
  epochs     releases that declare which version of their data they write and read
  rehearsal  the way back tried on a copy: SQLite in a volume, a PostgreSQL and a Valkey service
  previews   a manifest that cannot be read keeps the app's previews and their data
  backup     a run that lost a part ends with an error and names it; a volume added later is taken; a full Valkey
  writers    SQLite files an app writes all the time are whole in every backup; old snapshots go, what is needed stays
  pitr       after a point-in-time replace the next backup is whole
  engine     a PostgreSQL and a Valkey on an older build of their engine move to this release's, with everything in them

For a throw-away guest only: it deploys, breaks and deletes. It needs what the upgrade test set up: the apps hello and
dbapp, the PostgreSQL service upg, and a clone of the state repository that can push (--state). Each case removes what
it made; the timers are stopped while it runs, so what is seen is what the case did. One line per check, exit 1 when
one failed.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

LIB = Path("/var/lib/paas")
DOMAIN = "upgrade-test.example"
REG = "127.0.0.1:5000"
UNITS = ("paas-reconcile.timer", "paas-watchdog.timer", "paas-autodeploy.timer", "paas-autodeploy.path", "paas-backup.timer")
ENV = Path("/etc/paas/backup.env")
BACKUPS = Path("/var/backups/paas-day2")
LEDGER = Path("/var/lib/paas-ledger/backup-status.json")
FAILED: list[str] = []
STATE = Path("/root/state")


# ------------------------------------------------------------------------------------------------------------- tools
def sh(cmd: str, ok: bool = True, timeout: int = 900) -> str:
    r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=timeout)
    if ok and r.returncode:
        raise RuntimeError(f"{cmd}: exit {r.returncode}: {(r.stderr or r.stdout)[-600:]}")
    return r.stdout.strip()


def pctl(*args: str, timeout: int = 900) -> tuple[int, str]:
    r = subprocess.run(["pctl", *args], capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr).strip()


def answer(*args: str):
    return json.loads(subprocess.run(["pctl", "--json", *args], capture_output=True, text=True, timeout=900).stdout)


def check(name: str, ok, detail="") -> None:
    print(("ok    " if ok else "FAIL  ") + name + (f"  ({detail})" if detail != "" else ""), flush=True)
    if not ok:
        FAILED.append(name)


def reconcile() -> dict:
    r = subprocess.run(["pctl", "reconcile"], capture_output=True, text=True, timeout=900)
    if not r.stdout.startswith("{"):
        raise RuntimeError(f"pctl reconcile: exit {r.returncode}: {(r.stdout + r.stderr)[-600:]}")
    d = json.loads(r.stdout)
    d = {k: v for k, v in d.items() if v and k in ("deployed", "failed", "standing", "pending", "waiting", "removed")}
    print("      reconcile:", json.dumps(d), flush=True)
    return d


def push(message: str) -> None:
    sh(f"cd {STATE} && git add -A && git commit -qm '{message}' && git pull -q --rebase && git push -q origin main")


def serves(app: str, env: str = "production") -> str | None:
    with contextlib.suppress(OSError):
        return json.loads((LIB / "apps" / app / env / "active.json").read_text())["release"]
    return None


def says(app: str) -> str:
    return sh(f"curl -s -m 5 -H 'Host: {app}.{DOMAIN}' http://127.0.0.1:8080/", ok=False)


def stamp() -> str:
    """Now, as a second in which nothing has happened yet: what is recorded carries its second only."""
    time.sleep(1.01 - time.time() % 1)
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def events(since: str, *names: str) -> list[dict]:
    out = []
    for line in (LIB / "events.jsonl").read_text().splitlines():
        with contextlib.suppress(ValueError):
            e = json.loads(line)
            if e.get("event") in names and str(e.get("ts")) >= since:
                out.append(e)
    return out


def doctor(*words: str) -> list[str]:
    return [f["title"] for f in answer("doctor") if any(w in json.dumps(f) for w in words)]


def image() -> str:
    return re.search(r"image: (\S+)", (STATE / "apps/hello/compose.yaml").read_text()).group(1)


def remove(app: str, *envs: str) -> None:
    shutil.rmtree(STATE / "apps" / app, ignore_errors=True)
    push(f"day 2: {app} removed")
    for env in envs:
        if (LIB / "apps" / app / env).exists():
            rc, out = pctl("destroy", app, env, "--purge-volumes", "--yes")
            print(f"      destroy {app}/{env}: exit {rc}" + (f": {out[-300:]}" if rc else ""), flush=True)


# --------------------------------------------------------------------------------------------------- a small app
SHOP = '''
import http.server, os, sqlite3, threading, time
V, MODE = "%s", "%s"
c = sqlite3.connect("/data/app.db", check_same_thread=False)
c.execute("PRAGMA journal_mode=WAL")
c.execute("CREATE TABLE IF NOT EXISTS acct(id INTEGER PRIMARY KEY, amount INTEGER)")
c.execute("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT)")
if not c.execute("SELECT count(*) FROM acct").fetchone()[0]:
    c.execute("INSERT INTO acct VALUES(1, 25)")
unit = (c.execute("SELECT v FROM meta WHERE k='unit'").fetchone() or ["euro"])[0]
if V != "1" and unit == "euro":            # the same column, another meaning: no schema comparison would show it
    c.execute("UPDATE acct SET amount=amount*100")
    c.execute("INSERT OR REPLACE INTO meta VALUES('unit', 'cent')")
c.commit()
if MODE == "crash":
    threading.Thread(target=lambda: (time.sleep(9), os._exit(3)), daemon=True).start()
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        a = c.execute("SELECT amount FROM acct WHERE id=1").fetchone()[0]
        b = f"v{V} balance {a if V == '1' else a / 100:.2f}".encode()
        self.send_response(200); self.send_header("content-length", str(len(b))); self.end_headers(); self.wfile.write(b)
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
'''


def shop(version: str, mode: str = "ok", extra: str = "", preview: str = "") -> None:
    """An app that keeps SQLite in a volume; version 2 rewrites the stored amounts, as a release may do at its start."""
    d = STATE / "apps/shop"
    d.mkdir(parents=True, exist_ok=True)
    (d / "paas.toml").write_text(
        'name = "shop"\nroute_service = "web"\nport = 8080\nhealth_path = "/"\n'
        '[defaults]\nmemory = "96m"\ncpus = 0.5\ndrain_seconds = 1\nwait_timeout = 60\n'
        f'{preview}[env.production]\nhosts = ["shop.{DOMAIN}"]\n{extra}')
    web = {"image": image(), "user": "10001:10001", "command": ["python", "-u", "-c", (SHOP % (version, mode)).replace("$", "$$")],
           "volumes": ["data:/data"],
           "healthcheck": {"test": ["CMD", "wget", "-q", "-O-", "http://127.0.0.1:8080/"], "interval": "5s",
                           "start_interval": "1s", "start_period": "10s", "retries": 3}}
    (d / "compose.yaml").write_text(json.dumps({"services": {"web": web}, "volumes": {"data": {}}}, indent=1))
    push(f"day 2: shop {version} {mode}")


def watch(since: str, *until: str) -> list[str]:
    """The watchdog's timer, by hand, until it decided."""
    for _ in range(25):
        time.sleep(8)
        pctl("watchdog")
        got = [e["event"] for e in events(since, *until)]
        if got:
            return got
    return []


# ------------------------------------------------------------------------------------------------------------- cases
def rollback() -> None:
    reconcile()
    old, f = serves("hello"), STATE / "apps/hello/compose.yaml"
    good = f.read_text()
    try:
        f.write_text(re.sub(r"APP_NAME: .*", "APP_NAME: hello-two", good))
        push("day 2: hello two")
        reconcile()
        new = serves("hello")
        check("a new release serves", new != old and '"hello-two"' in says("hello"))
        rc, out = pctl("rollback", "hello", "production")
        check("the rollback goes back to the release before", rc == 0 and serves("hello") == old, out[-200:] if rc else "")
        waits = [reconcile().get("waiting") or [] for _ in range(2)]
        check("two reconciles later it still serves the release the person chose", serves("hello") == old and '"hello"' in says("hello"))
        check("reconcile says what waits and why", all("hello/production" in w[0] and "rolled back" in w[0] for w in waits if w) and all(waits))
        mine = next(a for a in answer("status")["apps"] if a["app"] == "hello")
        check("status names the hold and the way out", (mine.get("waiting") or {}).get("next") == "pctl resume hello production", mine.get("waiting"))
        rc, out = pctl("rollback", "hello", "production")
        now = serves("hello")                  # one release further back, or, where none is left, the same one and a refusal
        right = now != new and (now != old) == (rc == 0)
        check("a second rollback does not go forward to the release that was left", right, "" if right else (rc, old, new, now, out[-200:]))
        rc, out = pctl("resume", "hello", "production")
        reconcile()
        check("resume: Git decides again", rc == 0 and serves("hello") == new, out[-200:] if rc else "")
    finally:
        f.write_text(good)
        push("day 2: hello as it was")
        pctl("resume", "hello", "production")
        reconcile()


def order() -> None:
    d = STATE / "apps/gate"
    shutil.copytree(STATE / "apps/hello", d)
    try:
        for f in ("compose.yaml", "paas.toml"):
            text = (d / f).read_text().replace(f"hello.{DOMAIN}", f"gate.{DOMAIN}").replace("APP_NAME: hello", "APP_NAME: gate")
            (d / f).write_text(re.sub(r'^name = "hello"', 'name = "gate"', text, flags=re.M))
        with (d / "paas.toml").open("a") as f:
            f.write(f'\n[env.staging]\nhosts = ["gate-staging.{DOMAIN}"]\nwait_timeout = 40\n[autodeploy]\n'
                    'repo = "https://github.com/example/gate.git"\nbranch = "main"\nservice = "web"\nenvs = ["staging", "production"]\n')
        push("day 2: an app with staging and production")
        reconcile()
        before = serves("gate", "staging"), serves("gate")
        check("both environments serve", all(before), before)
        sh(f"docker build -q -t {REG}/testapp:bad --build-arg APP_VERSION=bad --build-arg FAIL_HEALTH=1 "
           f"{Path(__file__).resolve().parent}/testapp && docker push -q {REG}/testapp:bad")
        bad = sh(f"docker inspect --format '{{{{index .RepoDigests 0}}}}' {REG}/testapp:bad")
        (d / "compose.yaml").write_text((d / "compose.yaml").read_text().replace(image(), bad))
        push("day 2: an image that never gets healthy")
        t = stamp()
        reconcile()
        waits = " | ".join(reconcile().get("waiting") or [])
        tried = {e.get("env") for e in events(t, "deploy.started", "deploy.failed", "deploy.succeeded") if e.get("app") == "gate"}
        check("staging rejected it and production never saw it", tried == {"staging"} and (serves("gate", "staging"), serves("gate")) == before, tried)
        check("reconcile says what production waits for", "gate/production" in waits and "staging rejected this image" in waits, waits)
    finally:
        remove("gate", "staging", "production")


def data() -> None:
    try:
        shop("1")
        reconcile()
        v1 = serves("shop")
        check("version 1 serves", "v1 balance 25.00" in says("shop"), says("shop"))
        t = stamp()
        shop("2", "crash")
        reconcile()
        v2 = serves("shop")
        check("version 2 rewrote the file and went live", v2 != v1 and "v2 balance 25.00" in says("shop"), says("shop"))
        got = watch(t, "rollback.held", "rollback.auto")
        check("the watchdog held: it does not put version 1 on that file", got == ["rollback.held"] and serves("shop") == v2, got)
        check("the doctor says that it waits for a person", doctor("the automatic rollback waits for you"))
        rc, out = pctl("rollback", "shop", "production")
        check("a person can go back", rc == 0 and serves("shop") == v1, out[-200:] if rc else "")
        t = stamp()
        shop("3", "crash", '[migration]\nkind = "none"\n')
        reconcile()
        v3 = serves("shop")
        got = watch(t, "rollback.held", "rollback.auto")
        check("a release that declares no change of data goes back by itself", v3 not in (v1, v2) and got == ["rollback.auto"] and serves("shop") == v1, got)
    finally:
        remove("shop", "production")


def epochs() -> None:
    """[data] writes/reads: who may go back on what, decided by what the releases declare (docs/rollback.md, "Data epochs")."""
    try:
        shop("1", extra='[data]\nwrites = 1\nreads = "1"\n')
        reconcile()
        v1 = serves("shop")
        check("version 1 writes epoch 1", "epoch 1, written by" in pctl("data", "shop", "production")[1], pctl("data", "shop", "production")[1])
        shop("2", "crash", '[data]\nwrites = 2\nreads = "1..2"\n')
        pending = reconcile().get("pending") or []
        check("a release that writes what the live one does not read asks first", any("shop/production" in str(x) for x in pending) and serves("shop") == v1, pending)
        rid = json.loads((LIB / "apps/shop/production/pending.json").read_text())["release"]
        pctl("approve", "shop", "production", rid)
        t = stamp()
        reconcile()
        check("approved, it serves", serves("shop") == rid)
        got = watch(t, "rollback.held", "rollback.auto")
        why = " ".join(str(e.get("error")) for e in events(t, "rollback.held"))
        check("the watchdog does not put version 1 on it, and says which epoch it is", got == ["rollback.held"] and "the data is at epoch 2" in why and serves("shop") == rid, why)
        rc, out = pctl("rollback", "shop", "production")
        check("a person is asked for the explicit yes", rc != 0 and "--schema-changed-ok" in out and serves("shop") == rid, out[-300:])
        shop("3", extra='[data]\nwrites = 2\nreads = "1..2"\n')
        reconcile()
        v3 = serves("shop")
        t = stamp()
        shop("4", "crash", '[data]\nwrites = 2\nreads = "1..2"\n')
        reconcile()
        v4 = serves("shop")
        got = watch(t, "rollback.held", "rollback.auto")
        check("between releases that read each other's data it goes back by itself", v3 not in (v1, rid) and v4 != v3 and got == ["rollback.auto"] and serves("shop") == v3, got)
    finally:
        remove("shop", "production")


TILL = '''
import base64, hashlib, hmac, http.server, os, socket, struct, sys, urllib.parse
V = "%s"
def parts(name):
    u = urllib.parse.urlparse(open("/run/secrets/" + name).read().strip())
    return socket.create_connection((u.hostname, u.port), 5), u.username, u.password, u.path.strip("/")
def sql(text):
    """One simple query over PostgreSQL's own protocol, with its SCRAM login: the image has no client."""
    s, user, word, db = parts("DATABASE_URL")
    f = s.makefile("rb")
    def msg(kind, body): s.sendall(kind + struct.pack("!i", len(body) + 4) + body)
    def got():
        k = f.read(1); return k, f.read(struct.unpack("!i", f.read(4))[0] - 4)
    msg(b"", struct.pack("!i", 196608) + b"user\\0" + user.encode() + b"\\0database\\0" + db.encode() + b"\\0\\0")
    nonce, rows = base64.b64encode(os.urandom(18)).decode(), []
    first = "n=,r=" + nonce
    while True:
        k, b = got()
        if k == b"E": raise RuntimeError(b.replace(b"\\0", b" ").decode())
        if k == b"R":
            how = struct.unpack("!i", b[:4])[0]
            if how == 10:
                body = ("n,," + first).encode()
                msg(b"p", b"SCRAM-SHA-256\\0" + struct.pack("!i", len(body)) + body)
            elif how == 11:
                srv = b[4:].decode(); d = dict(x.split("=", 1) for x in srv.split(","))
                salted = hashlib.pbkdf2_hmac("sha256", word.encode(), base64.b64decode(d["s"]), int(d["i"]))
                last = "c=biws,r=" + d["r"]
                key = hmac.digest(salted, b"Client Key", "sha256")
                sig = hmac.digest(hashlib.sha256(key).digest(), ",".join((first, srv, last)).encode(), "sha256")
                msg(b"p", (last + ",p=" + base64.b64encode(bytes(a ^ c for a, c in zip(key, sig))).decode()).encode())
        if k == b"Z":
            if text is None: s.close(); return rows
            msg(b"Q", text.encode() + b"\\0"); text = None
        if k == b"D": rows.append(b[6:].decode())
def store(*words):
    s, user, word, _ = parts("CACHE_URL")
    f = s.makefile("rb"); out = b""
    for ws in (("AUTH", user, word), words):
        s.sendall(b"".join([b"*%%d\\r\\n" %% len(ws)] + [b"$%%d\\r\\n%%s\\r\\n" %% (len(w), w.encode()) for w in ws]))
        out = f.readline().strip()
        if out[:1] == b"-": raise RuntimeError(out.decode())
        if out[:1] == b"$": out = f.readline().strip()
    s.close(); return out.decode()
if len(sys.argv) > 1:
    print(sql(sys.argv[1])); sys.exit()
sql("CREATE TABLE IF NOT EXISTS acct(id int PRIMARY KEY, amount int); INSERT INTO acct VALUES(1, 25) ON CONFLICT DO NOTHING")
if store("EXISTS", "visits") == ":0": store("SET", "visits", "7")
if V == "2": store("DEL", "visits"); store("RPUSH", "visits", "7")
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        code = 200
        try:
            b = "ok" if self.path == "/" else store("GET", "visits") if self.path == "/visits" else sql("SELECT amount FROM acct WHERE id=1")[0]
        except Exception as e:
            code, b = 500, str(e)
        b = b.encode()
        self.send_response(code); self.send_header("content-length", str(len(b))); self.end_headers(); self.wfile.write(b)
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
'''


ASKS = '[migration]\nkind = "destructive"\n'            # its deploy waits for a person, who tries the way back first


def till(version: str, migration: str = "") -> None:
    """An app on a PostgreSQL and a Valkey service; its release command is the SQL it is given."""
    d = STATE / "apps/till"
    d.mkdir(parents=True, exist_ok=True)
    step = ('[release]\ncommand = ["python", "-c", "import os; exec(os.environ[\'TILL\'])", "%s"]\n' % migration) if migration else ""
    (d / "paas.toml").write_text(
        'name = "till"\nroute_service = "web"\nport = 8080\nhealth_path = "/"\n[defaults]\nmemory = "96m"\ncpus = 0.5\ndrain_seconds = 1\n'
        f'wait_timeout = 60\n[env.production]\nhosts = ["till.{DOMAIN}"]\n[bindings.DATABASE_URL]\nservice = "upg"\nkind = "postgres"\n'
        f'[bindings.CACHE_URL]\nservice = "tillkv"\nkind = "valkey"\n[rehearsal]\npaths = ["/total", "/visits"]\n{step}{ASKS if step or version != "1" else ""}')
    web = {"image": image(), "user": "10001:10001", "command": ["python", "-u", "-c", "import os; exec(os.environ['TILL'])"],
           "environment": {"TILL": (TILL % version).replace("$", "$$")},
           "healthcheck": {"test": ["CMD", "wget", "-q", "-O-", "http://127.0.0.1:8080/"], "interval": "5s",
                           "start_interval": "1s", "start_period": "10s", "retries": 3}}
    (d / "compose.yaml").write_text(json.dumps({"services": {"web": web}}, indent=1))
    push(f"day 2: till {version} {migration[:30]}")


def rehearsal() -> None:
    """pctl rehearse: the release that serves, on a copy of the data the next one has touched (docs/rollback.md, "Rehearsal")."""
    def made() -> list[str]:
        return [x for k in ("ps -a", "volume ls", "network ls") for x in sh(f"docker {k} -q --filter label=paas.rehearsal").split()]

    def live() -> str:
        return sh("docker ps --format '{{.ID}} {{.Names}}' | grep -E ' (shop|till)-production-' | sort; docker exec $(docker ps -q --filter label=paas.app=shop) "
                  "python -c \"import sqlite3; print(sqlite3.connect('/data/app.db').execute('SELECT * FROM acct').fetchall())\"")

    def tried(app: str) -> tuple[int, dict]:
        reconcile()
        r = subprocess.run(["pctl", "--json", "rehearse", app, "production"], capture_output=True, text=True, timeout=900)
        with contextlib.suppress(ValueError):
            return r.returncode, json.loads(r.stdout)
        return r.returncode, {"said": (r.stdout + r.stderr)[-600:]}

    try:
        if "tillkv" not in sh("ls /var/lib/paas/services"):
            rc, out = pctl("service", "create", "valkey", "tillkv", "--memory", "64m")
            check("a Valkey service", rc == 0, "" if rc == 0 else out[-300:])
        shop("1")
        till("1")
        reconcile()
        v1, was = serves("shop"), live()
        shop("2", extra=ASKS)
        rc, got = tried("shop")
        diff = (got.get("differences") or [{}])[0]
        check("an amount that is rewritten in SQLite: going back does not work, and it says what a visitor would see",
              rc == 3 and got.get("verdict") == "unsafe" and (diff.get("today"), diff.get("after")) == ("v1 balance 25.00", "v1 balance 2500.00"), got)
        check("production was not touched, and nothing is left", live() == was and made() == [] and serves("shop") == v1, made())
        shop("1", "ok-again", ASKS)
        rc, got = tried("shop")
        check("a release that changes nothing: it works", rc == 0 and got.get("verdict") == "safe" and got.get("compared") == 1, got)

        for sql, want in (("ALTER TABLE acct ADD COLUMN note text", (0, "safe")), ("ALTER TABLE acct RENAME COLUMN amount TO cents", (3, "unsafe"))):
            till("1", sql)
            rc, got = tried("till")
            check(f"PostgreSQL, {sql[17:40]}: {want[1]}", (rc, got.get("verdict")) == want and got.get("paths") == 2, got)
        till("2")
        rc, got = tried("till")
        check("a key of another type in Valkey: unsafe, and only that answer differs",
              rc == 3 and [d["path"] for d in got.get("differences") or []] == ["/visits"] and got.get("compared") == 2, got)
        check("production was not touched, and nothing is left", live() == was and made() == [], made())

        shop("2", extra="[rehearsal]\nbefore_deploy = true\n")
        pending = reconcile().get("pending") or []
        check("before_deploy: the deploy waits for a person", any("shop/production" in str(x) for x in pending) and serves("shop") == v1, pending)
        rid = json.loads((LIB / "apps/shop/production/pending.json").read_text())["release"]
        pctl("approve", "shop", "production", rid)
        reconcile()
        check("approved, it serves", serves("shop") == rid)
        rc, out = pctl("rollback", "shop", "production")
        check("the way back it tried asks for the explicit yes", rc != 0 and "--schema-changed-ok" in out and "rehearsed" in out and serves("shop") == rid, out[-400:])

        shop("3", extra=ASKS)
        reconcile()
        p = subprocess.Popen(["pctl", "rehearse", "shop", "production"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        time.sleep(6)
        there = made()
        os.killpg(p.pid, 9)
        p.wait()
        reconcile()
        check("killed in the middle: the next reconcile takes its copies away", there and made() == [], [len(there), made()])
    finally:
        remove("shop", "production")
        remove("till", "production")
        pctl("service", "delete", "tillkv", "--confirm", "tillkv")
        sh("docker volume rm $(docker volume ls -q --filter label=paas.service-name=tillkv)", ok=False)


def previews() -> None:
    try:
        shop("1", preview='[env.preview]\nmemory = "96m"\n')
        d = STATE / "apps/shop/previews"
        d.mkdir(exist_ok=True)
        until = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 2 * 86400))
        for n in (1, 2):
            (d / f"pr-{n}.toml").write_text(f'expires = "{until}"\nimages = {{ "web" = "{image()}" }}\n')
        push("day 2: two previews")
        reconcile()

        def live() -> tuple:
            return (sorted(sh("docker ps --format '{{.Names}}' | grep '^shop-pr-' || true").split()),
                    sorted(sh("docker volume ls -q | grep '^paas.shop.pr-' || true").split()))
        two = live()
        check("two previews, each with a volume", (len(two[0]), len(two[1])) == (2, 2), two)
        f = STATE / "apps/shop/paas.toml"
        good = f.read_text()
        f.write_text(good + "\nbroken = = 1\n")
        push("day 2: a line that cannot be read")
        first, then = reconcile(), reconcile()          # news once, then standing: said again, but no failed run
        failed = [first.get("failed") or [], then.get("standing") or []]
        check("they and their data are still there", live() == two, live())
        check("reconcile says that the manifest cannot be read", all(any(x.startswith("shop: ") for x in one) for one in failed))
        f.write_text(good)
        (d / "pr-2.toml").unlink()
        push("day 2: repaired; the second preview closed")
        reconcile()
        left = live()
        check("a closed preview still goes, with its volume", [len(x) for x in left] == [1, 1] and "pr-1" in left[0][0], left)
    finally:
        remove("shop", "pr-1", "pr-2", "production")


def repository() -> None:
    BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = BACKUPS / "pass"
    if not key.exists():
        key.touch(mode=0o600)
        key.write_text(sh("openssl rand -hex 24") + "\n")
    ENV.touch(mode=0o600)
    ENV.write_text(f"RESTIC_REPOSITORY={BACKUPS}/repo\nRESTIC_PASSWORD_FILE={key}\n")


def unit(name: str) -> tuple[int, str]:
    """One run of a timer's service, with what it said."""
    r = subprocess.run(["systemctl", "start", f"{name}.service"], capture_output=True, text=True, timeout=3600)
    return r.returncode, r.stderr + (sh(f"journalctl -u {name}.service -n 30 -o cat --no-pager", ok=False) if r.returncode else "")


def due(what: str) -> None:
    """The weekly work is done once a week: as if this one had not been done yet."""
    if LEDGER.exists():
        rec = json.loads(LEDGER.read_text())
        rec.pop(what, None)
        LEDGER.write_text(json.dumps(rec))


def newest(path: str) -> str:
    return sh(f"set -a; . {ENV}; set +a; restic ls latest --tag paas {path}", ok=False)


def psql(sql: str, db: str = "postgres") -> str:
    return sh(f"docker exec -i paas-svc-upg psql -U postgres -v ON_ERROR_STOP=1 -tA -d {db} <<'SQL'\n{sql}\nSQL")


def backup() -> None:
    pgdata, file = "/var/lib/postgresql/data", None
    try:
        repository()
        shop("1")
        reconcile()
        mount = sh("docker volume inspect -f '{{.Mountpoint}}' paas.shop.production.data")
        rc, out = pctl("backup", "run")
        check("a run with everything in it is ok", rc == 0 and answer("backup", "status")["last_run"]["status"] == "ok", out[-300:] if rc else "")
        check("a volume outside [backup] is not in it, and the doctor says so", "app.db" not in newest(mount) and doctor("write to volumes that no backup takes"))
        shop("1", extra='[backup]\nvolumes = ["data"]\n')
        reconcile()
        rc, out = pctl("backup", "run")
        check("the volume added to [backup] later is in the next run", rc == 0 and "app.db" in newest(mount), out[-300:] if rc else "")

        psql("CREATE DATABASE damaged")                             # one table whose file is gone: that dump cannot be made
        psql("CREATE TABLE t AS SELECT g FROM generate_series(1, 1000) g; CHECKPOINT;", "damaged")
        file = f"{pgdata}/{psql('SELECT pg_relation_filepath(chr(116))', 'damaged')}"
        sh(f"docker exec paas-svc-upg mv {file} {file}.gone && docker restart paas-svc-upg")
        sh("for i in $(seq 60); do docker exec paas-svc-upg pg_isready -q -U postgres && exit 0; sleep 1; done; exit 1")
        t = stamp()
        rc, out = pctl("backup", "run")
        last = answer("backup", "status")["last_run"]
        check("a database that cannot be dumped: the run ends with an error that names the cause", rc == 1 and "could not open file" in out, out[-300:])
        check("recorded as partial, everything else stored", (last["status"], last["ok"], bool(last.get("snapshot"))) == ("partial", False, True))
        check("one alert, for the part", [e.get("stage") for e in events(t, "backup.failed")] == ["service:upg"])
        check("the doctor says it", doctor("The last backup is incomplete"))
        sh("systemctl start paas-backup.service", ok=False)
        check("the nightly unit fails with it", "Result=exit-code" in sh("systemctl show paas-backup.service -p Result", ok=False))
        sh(f"docker exec paas-svc-upg mv {file}.gone {file}")
        file = None
        rc, out = pctl("backup", "run")
        check("repaired: the next run is whole, and the doctor quiet about it", rc == 0 and not doctor("The last backup is incomplete"), out[-300:] if rc else "")

        rc, out = pctl("service", "create", "valkey", "day2", "--memory", "128m")
        check("a Valkey service", rc == 0, out[-300:] if rc else "")
        keys = fill("day2", 0.90)
        one = "docker inspect -f '{{.State.StartedAt}} {{.RestartCount}} {{.State.OOMKilled}}' paas-svc-day2"
        before = sh(one)
        rc, out = pctl("service", "backup", "day2")
        check(f"Valkey at 90 % of its memory ({keys} keys): the backup is made and the engine keeps running", rc == 0 and sh(one) == before,
              out[-300:] if rc else "")
        rc, out = pctl("service", "drill", "day2")
        check("and it restores, every key", rc == 0 and f'"keys_restored": {keys}' in out, out[-300:] if rc else "")
    finally:
        if file:
            sh(f"docker exec paas-svc-upg mv {file}.gone {file}", ok=False)
        with contextlib.suppress(RuntimeError):
            psql("DROP DATABASE IF EXISTS damaged WITH (FORCE)")
        pctl("service", "delete", "day2", "--purge", "--confirm", "day2")
        remove("shop", "production")
        forget_backups()


def fill(name: str, share: float) -> int:
    """Write keys until the dataset takes that share of maxmemory, with the platform's own login."""
    sys.path.insert(0, str(Path("/usr/local/sbin/pctl").resolve().parent))
    import pctl as p
    import services
    ctx = p.Ctx(Path("/etc/paas/platform.toml"))
    svc, n = services.load(ctx, name), 0
    script = ('for i = tonumber(ARGV[1]), tonumber(ARGV[2]) do redis.call("SET", "k" .. i, string.rep(i .. "-", 700)) end '
              'return redis.call("DBSIZE")')

    def used() -> float:
        info = services._vk(p, ctx, svc, "INFO", "memory")
        return int(re.search(r"^used_memory:(\d+)", info, re.M).group(1)) / int(re.search(r"^maxmemory:(\d+)", info, re.M).group(1))
    while used() < share:
        services._vk(p, ctx, svc, "EVAL", script, "0", str(n + 1), str(n + 400))
        n += 400
        time.sleep(0.2)
    time.sleep(3)
    return int(services._vk(p, ctx, svc, "DBSIZE").strip())


# two databases that never rest: every transaction moves an amount between two tables, so the sums say whether a copy
# holds one state of the file or pieces of two
WRITER = '''
import os, sqlite3, sys, time
f, mode = sys.argv[1], sys.argv[2]
c = sqlite3.connect(f, timeout=30, isolation_level=None)
c.execute("PRAGMA journal_mode=" + mode)
for t in ("a", "b"):
    c.execute(f"CREATE TABLE IF NOT EXISTS {t}(id INTEGER PRIMARY KEY, x INTEGER, pad BLOB)")
n, beat = 0, os.open(f + ".beat", os.O_WRONLY | os.O_CREAT, 0o600)
while True:
    try:
        c.execute("BEGIN IMMEDIATE")
        for i in range(20):
            x = int.from_bytes(os.urandom(4), "big")
            c.execute("INSERT INTO a(x, pad) VALUES(?, ?)", (x, os.urandom(900)))
            c.execute("INSERT INTO b(x, pad) VALUES(?, ?)", (-x, os.urandom(900)))
        c.execute("DELETE FROM a WHERE id % 7 = 0 AND x = 0")
        c.execute("COMMIT")
    except sqlite3.Error as e:
        open(f + ".errors", "a").write(str(e) + "\\n")
        time.sleep(1)
        continue
    n += 1
    os.pwrite(beat, b"%012d" % n, 0)
    time.sleep(0.005)
'''


def writers() -> None:
    """What a backup takes while the app writes (DR-10), and what is left of a repository that is a year old (DR-14)."""
    dbs = {"wal.db": "WAL", "journal.db": "DELETE"}
    try:
        repository()
        shop("1", extra='[backup]\nvolumes = ["data"]\n')
        reconcile()
        vol = Path(sh("docker volume inspect -f '{{.Mountpoint}}' paas.shop.production.data"))
        web = sh("docker ps -q --filter label=paas.app=shop --filter label=paas.env=production | head -1")
        for name, mode in dbs.items():
            subprocess.run(["docker", "exec", "-d", web, "python", "-c", WRITER, f"/data/{name}", mode], check=True)

        def beats() -> list[int]:
            return [int((vol / f"{n}.beat").read_text() or 0) if (vol / f"{n}.beat").exists() else 0 for n in dbs]
        for _ in range(60):
            if min(beats()) > 100:
                break
            time.sleep(1)
        owner = (vol / "app.db").stat().st_uid
        restic = f"set -a; . {ENV}; set +a; restic"

        # a repository in its second year: a night's files, 400 days ago to yesterday, and one snapshot of somebody else's
        old = BACKUPS / "old"
        old.mkdir(exist_ok=True)
        (old / "f").write_text("a night's files\n")
        sh(f"{restic} init -q", ok=False)
        nights = [*range(1, 16), *range(20, 100, 10), *range(120, 401, 40)]
        now = time.time()
        for d in nights:
            sh(f"{restic} backup -q --tag paas --time '{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(now - d * 86400))}' {old}")
        sh(f"{restic} backup -q --tag mine --time '{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(now - 390 * 86400))}' {old}")
        due("retention")                                    # done a moment ago for an earlier case's repository

        def sums(f: Path) -> str:
            """What is wrong with this file, or nothing."""
            con = sqlite3.connect(f)
            try:
                if (said := con.execute("PRAGMA integrity_check").fetchall()) != [("ok",)]:
                    return str(said)[:200]
                if con.execute("SELECT count(*) FROM sqlite_master WHERE name = 'b'").fetchone()[0]:
                    total, rows = con.execute("SELECT (SELECT sum(x) FROM a) + (SELECT sum(x) FROM b), (SELECT count(*) FROM a)").fetchone()
                    return "" if total == 0 and rows > 100 else f"the sums differ by {total} over {rows} rows"
                return ""
            except sqlite3.DatabaseError as e:
                return str(e)
            finally:
                con.close()

        whole, tested, plain = [], [], 0
        for n in range(4):
            before = beats()
            rc, out = pctl("backup", "run") if n < 3 else unit("paas-backup")       # and as it runs at night, in its unit's own limits
            last = answer("backup", "status")["last_run"]
            if rc or last.get("sqlite") != 3:
                whole.append(f"run {n}: exit {rc}, {last.get('sqlite')} copies: {out[-200:]}")
            to = BACKUPS / f"r{n}"
            sh(f"{restic} restore -q latest --tag paas --target {to}")
            copies = [x for x in to.rglob("sqlite-copies/*/db")]
            if len(copies) != 3:
                whole.append(f"run {n}: {len(copies)} copies in the snapshot")
            whole += [f"run {n}: {copy.parent.name}: {said}" for copy in copies if (said := sums(copy))]
            plain += sum(bool(sums(Path(f"{to}{vol}/{x}"))) for x in dbs)
            shutil.rmtree(to)
            got = answer("backup", "restore-test")
            tested.append((got["ok"], got.get("sqlite_checked"), got["mismatched"]))
            if any(b <= a for a, b in zip(before, beats())):
                whole.append(f"run {n}: a writer stood still")
        check("SQLite files under constant writes: four backups, every copy of every file whole, its sums zero", not whole,
              whole or f"{beats()} transactions meanwhile; of the {4 * len(dbs)} plain copies beside them {plain} were damaged")
        check("the restore test passes beside the writers", all(t == (True, 3, 0) for t in tested), tested)
        t = stamp()
        due("restore_test")
        rc, out = unit("paas-proof")
        proof = answer("backup", "status").get("last_restore_test") or {}
        check("the weekly proof, in its unit, restores beside them as well", rc == 0 and proof.get("ok") and str(proof.get("ts")) >= t, out[-400:] if rc else proof)
        wrong = [f.read_text()[:200] for f in vol.glob("*.errors")]
        check("the app was told nothing of it: no error, no file that is not its own", not wrong and {f.stat().st_uid for f in vol.iterdir()} == {owner}
              and says("shop") == "v1 balance 25.00", wrong)

        snaps = json.loads(sh(f"{restic} snapshots --json"))
        age = sorted(round((now - datetime.datetime.fromisoformat(re.sub(r"\.\d+", "", s["time"])).timestamp()) / 86400)
                     for s in snaps if str(old) in s["paths"] and "paas" in s["tags"])
        said = json.loads(LEDGER.read_text()).get("retention")
        check("old snapshots went, the last eight days are all there, and one of each week and month before",
              set(range(1, 8)) <= set(age) and 14 <= len(age) < len(nights) and max(age) > 300, f"{len(nights)} before, now {age}")
        check("what is not the platform's stays", any("mine" in (s.get("tags") or []) for s in snaps))
        check("it is on the record", said and said.get("ok") and said.get("removed") == len(nights) - len(age), said)
        check("the repository is sound after it", pctl("backup", "verify")[0] == 0 and "no errors were found" in sh(f"{restic} check 2>&1"))
    finally:
        remove("shop", "production")
        forget_backups()


def forget_backups() -> None:
    ENV.unlink(missing_ok=True)
    shutil.rmtree(BACKUPS, ignore_errors=True)
    sh("systemctl reset-failed paas-backup.service", ok=False)


def pitr() -> None:
    db, kept = "dbapp_production", None
    try:
        repository()
        rc, out = pctl("service", "pitr", "upg", "on")
        check("point-in-time recovery is on", rc == 0, out[-300:] if rc else "")
        psql("CREATE TABLE IF NOT EXISTS day2(x int); INSERT INTO day2 VALUES (1);", db)
        time.sleep(3)
        to = stamp()
        time.sleep(3)
        psql("INSERT INTO day2 VALUES (2);", db)
        wal = psql("SELECT pg_walfile_name(pg_switch_wal())", db)     # the engine archives once a minute by itself: not waited for here
        end = time.monotonic() + 90
        while psql(f"SELECT coalesce(last_archived_wal, '') >= '{wal}' FROM pg_stat_archiver", db) != "t" and time.monotonic() < end:
            time.sleep(1)
        rc, out = pctl("service", "pitr", "upg", "restore", "--to", to, "--database", db, "--replace", "--schema-changed-ok", "--confirm", db)
        kept = psql(f"SELECT datname FROM pg_database WHERE datname LIKE '{db}_before_%'")
        check("the recovered database took the live one's name; the live one is kept", rc == 0 and kept, out[-400:] if rc else kept)
        check("it is the database of that moment", psql("SELECT string_agg(x::text, ',') FROM day2", db) == "1")
        rc, out = pctl("backup", "run")
        check("the next backup is whole", rc == 0, out[-400:] if rc else "")
        check("and names the copy it left out", kept and kept in json.dumps(json.loads((LIB / "services/upg/service.json").read_text())["last_backup"]))
    finally:
        with contextlib.suppress(RuntimeError):
            psql("DROP TABLE IF EXISTS day2", db)
        if kept:
            rc, out = pctl("service", "pitr", "upg", "drop", kept, "--confirm", kept)
            print(f"      drop {kept}: exit {rc}" + (f": {out[-300:]}" if rc else ""), flush=True)
        pctl("service", "pitr", "upg", "off")
        forget_backups()


OLDER = {"postgres": ("docker.io/library/postgres:17.10-alpine@sha256:742f40ea20b9ff2ff31db5458d127452988a2164df9e17441e191f3b72252193", "17.10"),
         "valkey": ("docker.io/valkey/valkey:8.1.3-alpine@sha256:d827e7f7552cdee40cc7482dbae9da020f42bc47669af6f71182a4ef76a22773", "8.1.3")}


def engine() -> None:
    names = {"postgres": "day2pg", "valkey": "day2vk"}
    asks = {"postgres": "docker exec paas-svc-day2pg psql -XqAt -U postgres -c 'SHOW server_version; SELECT count(*), sum(x) FROM t' postgres",
            "valkey": "docker exec paas-svc-day2vk valkey-server --version | grep -o 'v=[0-9.]*'"}
    try:
        repository()
        for kind, name in names.items():
            rc, out = pctl("service", "create", kind, name, "--memory", "128m")
            check(f"a {kind} service", rc == 0, out[-300:] if rc else "")
            f, (image, version) = LIB / f"services/{name}/service.json", OLDER[kind]
            sh(f"docker pull -q {image}; docker stop -t 60 paas-svc-{name}; docker rm paas-svc-{name}")      # as one made by an older release
            rec = json.loads(f.read_text())
            new = rec["version"]
            f.write_text(json.dumps({**rec, "image": image, "version": version}))
            rc, out = pctl("service", "start", name)
            check(f"it runs {version}", rc == 0 and version in sh(asks[kind], ok=False).replace("v=", ""), out[-300:] if rc else "")
            if kind == "postgres":
                sh("docker exec paas-svc-day2pg psql -Xq -U postgres -c 'CREATE TABLE t AS SELECT x FROM generate_series(1, 50000) x' postgres")
                check("the doctor says so", doctor("run an engine without its latest fixes"))
            else:
                keys = fill(name, 0.3)
            rc, out = pctl("service", "update", name)
            check("without the typed name it only says what it would do", rc == 0 and "--confirm " + name in out and version in sh(asks[kind]))
            t = time.monotonic()
            rc, out = pctl("service", "update", name, "--confirm", name)
            away = re.search(r'"seconds_away": ([0-9.]+)', out)
            check(f"updated to {new}", rc == 0 and away and new in sh(asks[kind], ok=False),
                  f"{round(time.monotonic() - t)} s in all, {away[1]} s away" if away else out[-500:])
            check("nobody waited half a minute for it", away and float(away[1]) < 30, away[1] if away else "")
            if kind == "postgres":
                check("every row is there", "50000|1250025000" in sh(asks[kind]))
            else:
                check("every key is there", fill(name, 0.0) == keys)
            check("and there is nothing more to update", '"due": false' in pctl("--json", "service", "update", name)[1])
        check("the doctor has nothing more to say", not doctor("run an engine without its latest fixes"))
    finally:
        for name in names.values():
            pctl("service", "backup", name)
            rc, out = pctl("service", "delete", name, "--purge", "--confirm", name)
            check(f"{name} is gone again", rc == 0, out[-300:] if rc else "")
        forget_backups()


CASES = {f.__name__: f for f in (rollback, order, data, epochs, rehearsal, previews, backup, writers, pitr, engine)}


def main() -> int:
    global STATE
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("cases", nargs="+", choices=[*CASES, "all"])
    ap.add_argument("--state", type=Path, default=STATE, help="a clone of the state repository that can push")
    args = ap.parse_args()
    STATE = args.state
    os.umask(0o022)
    active = [t for t in UNITS if sh(f"systemctl is-active {t}", ok=False) == "active"]
    sh("systemctl stop " + " ".join(UNITS) + "; while [ \"$(systemctl show -p ActiveState --value paas-reconcile.service)\" = activating ]; do sleep 1; done", ok=False)
    try:
        for name in CASES if "all" in args.cases else args.cases:
            print(f"{name}:", flush=True)
            try:
                CASES[name]()
            except Exception as e:  # noqa: BLE001 - a case that broke is a failed check; the others still run
                check(f"{name} ran to its end", False, f"{type(e).__name__}: {str(e)[:600]}")
    finally:
        if active:
            sh("systemctl start " + " ".join(active), ok=False)
    print(f"{len(FAILED)} check(s) failed" if FAILED else "all checks passed", flush=True)
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
