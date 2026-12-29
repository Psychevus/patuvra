#!/usr/bin/env python3
"""What is left when the platform's work is cut off, on the real thing: Docker, systemd, PostgreSQL, a real disk. The
models (tools/model/) and the unit tests cut a simulated engine off at every step; this does it to an installed server.

    sudo python3 -I poc/crash-guest.py CASE...       (poc/upgrade-test-guest.sh runs each as a step)

  deploys   pctl is killed at eight points of a release switch while visitors keep arriving
  canary    ... while a canary starts, is promoted and retreats
  removal   ... while a closed preview is taken away with its data
  restore   ... while a lost database service is put back from its backup
  services  ... while a database service is made, proved by a drill, and recovered to a point in time beside itself
  seed      ... while a new environment's files and database are copied from production
  commands  a release command (a migration) and a job are on their way when the Docker guard and Docker are started anew, when pctl is killed,
            when the unit that deploys has had its time, and when somebody presses Ctrl-C: none is ended by the platform, none runs twice, and one
            that was stopped waits for a person
  disk      the disk is full while a release is due: the old one goes on serving, and the switch happens once there is room
  silent    Docker is there and does not answer: each command says so in its time, no app stands
            still, the watchdog starts it again and the next run goes on; and a Git server that does not answer
  load      deploys without an end (poc/install-test.sh takes the machine's power away in the middle: poc/power-cut.sh)
  after     what must be true after the power came back

For a throw-away guest only, like poc/day2-guest.py, whose tools and apps it uses. One line per check, exit 1 when one
failed.
"""
from __future__ import annotations

import argparse
import contextlib
import http.client
import json
import os
import re
import runpy
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

G = runpy.run_path(str(Path(__file__).resolve().with_name("day2-guest.py")), run_name="day2")
sh, pctl, answer, check, reconcile, push, serves, says, image, remove, shop, psql, repository, forget_backups = (G[k] for k in (
    "sh", "pctl", "answer", "check", "reconcile", "push", "serves", "says", "image", "remove", "shop", "psql", "repository", "forget_backups"))
LIB, DOMAIN, UNITS, FAILED = (G[k] for k in ("LIB", "DOMAIN", "UNITS", "FAILED"))
POWER = Path("/var/lib/paas-test/power-cut.json")          # what the load had finished before the power went


class Visitors(threading.Thread):
    """Somebody asks `host` twenty times a second; `lost` is every answer that was not a 200. `cut` is when the edge closed
    a connection without a word: Go's HTTP server does that to a request it reads in the moment its configuration is
    replaced (docs/architecture.md, "Release switches without reloads")."""
    def __init__(self, app: str = "hello"):
        super().__init__(daemon=True)
        self.host, self.asked, self.lost, self.cut, self.ended = f"{app}.{DOMAIN}", 0, [], [], threading.Event()

    def run(self) -> None:
        while not self.ended.wait(0.05):
            self.asked += 1
            t = time.strftime("%H:%M:%S")
            try:
                r = urllib.request.Request("http://127.0.0.1:8080/", headers={"Host": self.host})
                with urllib.request.urlopen(r, timeout=10) as a:
                    a.read()
            except urllib.error.HTTPError as e:
                self.lost.append(f"{t} {e.code}")
            except http.client.RemoteDisconnected:
                self.cut.append(time.time())
            except OSError as e:
                self.lost.append(f"{t} {type(e).__name__}")

    def judge(self, what: str = "no visitor noticed any of it") -> None:
        """Every request was answered; one closed in the very moment of a reload is said, and more than one in twenty reloads fails."""
        at = [json.loads(x)["ts"] for x in sh(f"docker logs --since {self.began:.0f} paas-edge-caddy-1 2>&1", ok=False).splitlines()
              if '"load complete"' in x and x.startswith("{")]
        cut = [x for x in self.cut if any(abs(x - y) < 0.5 for y in at)]
        lost = self.lost + [time.strftime("%H:%M:%S closed, no reload", time.localtime(x)) for x in self.cut if x not in cut]
        check(what, not lost and len(cut) <= 1 + len(at) // 20,
              f"{self.asked} requests, {len(lost)} lost {lost[:4]}, {len(cut)} closed by one of {len(at)} reloads")

    def __enter__(self):
        self.began = time.time()
        self.start()
        return self

    def __exit__(self, *_):
        self.ended.set()
        self.join(15)


def killed(after: float, *args: str, once="") -> bool:
    """`pctl ARGS`, killed with everything it started after that many seconds, counted from its start or from when the file
    `once` is there (or what it asks for is so). False: it had ended before."""
    p = subprocess.Popen(["pctl", *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    while once and not (once() if callable(once) else os.path.exists(once)) and p.poll() is None:
        time.sleep(0.005)
    try:
        p.wait(after)
        return False
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()
        return True


def seconds(*args: str) -> float:
    t = time.monotonic()
    rc, out = pctl(*args)
    if rc:
        raise RuntimeError(f"pctl {' '.join(args)}: exit {rc}: {out[-400:]}")
    print(f"      {' '.join(args)}: {' '.join(out.split())[:300]}", flush=True)
    return time.monotonic() - t


RUN = f"-run{int(time.time())}"      # a release is what its files say: one that failed in an earlier run is not tried again


def state() -> Path:
    return G["STATE"]


def name(value: str, extra: str = "") -> None:
    """hello answers with this name from the next release on."""
    f, t = state() / "apps/hello/compose.yaml", state() / "apps/hello/paas.toml"
    f.write_text(re.sub(r"APP_NAME: .*", f"APP_NAME: {value}{RUN}", f.read_text()))
    if extra and extra not in t.read_text():
        t.write_text(t.read_text().replace("[defaults]\n", "[defaults]\n" + extra))
    push(f"crash: hello is {value}")


def called() -> str:
    """The name hello answers with now; '' when nothing answers."""
    m = re.search(r'"app": "([^"]*)"', says("hello"))
    return re.sub(r"-run\d+$", "", m[1]) if m else ""


def releases(app: str, env: str = "production") -> list[str]:
    """The releases whose containers run now."""
    out = sh(f"docker ps --filter label=paas.app={app} --filter label=paas.env={env} --format '{{{{.Label \"paas.release\"}}}}'")
    return sorted(set(out.split()))


def whole(app: str, env: str = "production") -> str:
    """'' when one release runs, it is the one the record names, and nothing says that work is unfinished."""
    at, run = serves(app, env), releases(app, env)
    left = [f.name for f in (LIB / "apps" / app / env).glob("*.json") if f.name in ("deploy.json", "canary.json", "journal.json")]
    drift = [i for i in answer("drift").get("issues") or [] if f"{app}/{env}" in json.dumps(i)]
    return "" if run == [at] and not left and not drift else f"active {str(at)[:12]}, running {[r[:12] for r in run]}, left {left}, drift {drift}"


def points(n: int, whole_time: float) -> list[float]:
    return [round(whole_time * (i + 0.5) / n, 2) for i in range(n)]


# ------------------------------------------------------------------------------------------------------------- cases
def deploys() -> None:
    f = state() / "apps/hello/compose.yaml"
    good = f.read_text()
    reconcile()
    try:
        with Visitors() as v:
            name("measured")
            takes = seconds("reconcile")
            print(f"      a release switch takes {takes:.1f} s", flush=True)
            for i, after in enumerate(points(8, takes)):
                name(f"cut-{i}")
                cut = killed(after, "reconcile")
                now = called()
                reconcile()
                bad = whole("hello")
                check(f"killed after {after} s: the next run ends it", called() == f"cut-{i}" and not bad,
                      bad or ("" if cut else "it had ended by itself"))
                check("  and in between one of the two releases answered", now in ("measured", f"cut-{i - 1}", f"cut-{i}"), now)
        v.judge()
    finally:
        f.write_text(good)
        push("crash: hello as it was")
        reconcile()


def canary() -> None:
    f, t = state() / "apps/hello/compose.yaml", state() / "apps/hello/paas.toml"
    good = f.read_text(), t.read_text()
    split = 'strategy = "canary"\ncanary_steps = [50]\ncanary_step_seconds = 600\n'
    reconcile()
    try:
        name("before", split)
        reconcile()
        pctl("canary", "promote", "hello", "production")
        with Visitors() as v:
            name("measured")
            start = seconds("reconcile")
            up = seconds("canary", "promote", "hello", "production")
            name("measured-too")
            seconds("reconcile")
            back = seconds("canary", "abort", "hello", "production", "--reason", "measured")
            print(f"      start {start:.1f} s, promote {up:.1f} s, retreat {back:.1f} s", flush=True)
            for i, after in enumerate(points(3, start)):
                name(f"start-{i}")
                killed(after, "reconcile")
                reconcile()
                rc, out = pctl("canary", "promote", "hello", "production")
                bad = whole("hello")
                check(f"killed {after} s into its start: it can still be promoted", called() == f"start-{i}" and not bad, bad or (out[-200:] if rc else ""))
            for i, after in enumerate(points(3, up)):
                name(f"up-{i}")
                reconcile()
                killed(after, "canary", "promote", "hello", "production")
                reconcile()
                if (LIB / "apps/hello/production/canary.json").exists():
                    pctl("canary", "promote", "hello", "production")
                bad = whole("hello")
                check(f"killed {after} s into its promotion: it ends promoted", called() == f"up-{i}" and not bad, bad)
            last = called()
            for i, after in enumerate(points(3, back)):
                name(f"back-{i}")
                reconcile()
                killed(after, "canary", "abort", "hello", "production", "--reason", "cut off")
                reconcile()
                if (LIB / "apps/hello/production/canary.json").exists():
                    pctl("canary", "abort", "hello", "production", "--reason", "again")
                bad = whole("hello")
                check(f"killed {after} s into its retreat: the release before it serves", called() == last and not bad, bad)
        v.judge()
    finally:
        f.write_text(good[0])
        t.write_text(good[1])
        push("crash: hello as it was")
        pctl("canary", "abort", "hello", "production", "--reason", "the test is over")
        reconcile()


def removal() -> None:
    d = state() / "apps/shop/previews"

    def there() -> dict:
        return {"containers": sh("docker ps -aq --filter label=paas.app=shop --filter label=paas.env=pr-1").split(),
                "volumes": sh("docker volume ls -q | grep '^paas.shop.pr-1' || true").split(),
                "networks": sh("docker network ls --format '{{.Name}}' | grep 'shop.*pr-1' || true").split(),
                "records": [str(p) for p in (LIB / "apps/shop/pr-1").rglob("*") if p.name != "history.jsonl"]}

    def opened() -> None:
        until = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 2 * 86400))
        d.mkdir(exist_ok=True)
        (d / "pr-1.toml").write_text(f'expires = "{until}"\nimages = {{ "web" = "{image()}" }}\n')
        push("crash: a preview")
        reconcile()

    def closed() -> None:
        (d / "pr-1.toml").unlink()
        push("crash: the preview is closed")
    try:
        shop("1", preview='[env.preview]\nmemory = "96m"\n')
        opened()
        closed()
        takes = seconds("reconcile")
        check("a closed preview goes", not any(there().values()), there())
        for after in points(5, takes):
            opened()
            closed()
            killed(after, "reconcile")
            reconcile()
            check(f"killed {after} s into its removal: the next run takes the rest away", not any(there().values()), there())
        check("the app itself was not touched", says("shop").startswith("v1") and not whole("shop"), whole("shop"))
    finally:
        remove("shop", "pr-1", "production")


def restore() -> None:
    ask = "docker exec paas-svc-crashpg psql -XqAt -U postgres -c 'SELECT count(*), sum(x) FROM t' postgres"

    def lost() -> None:
        pctl("service", "stop", "crashpg")
        sh("docker rm -f paas-svc-crashpg >/dev/null 2>&1; docker volume ls -q | grep '^paas.svc.crashpg' | xargs -r docker volume rm", ok=False)
    try:
        repository()
        rc, out = pctl("service", "create", "postgres", "crashpg", "--memory", "256m")
        check("a service", rc == 0, out[-300:] if rc else "")
        sh("docker exec paas-svc-crashpg psql -XqAt -U postgres -c 'CREATE TABLE t AS SELECT x FROM generate_series(1, 200000) x' postgres")
        rows = sh(ask)
        rc, out = pctl("service", "backup", "crashpg")
        check("its backup", rc == 0, out[-300:] if rc else "")
        lost()
        rc, out = pctl("service", "start", "crashpg")
        check("a lost volume is not replaced by an empty one", rc != 0 and "service restore crashpg" in out and not of("crashpg-data"), out[-300:])
        takes = seconds("service", "restore", "crashpg")
        check("the lost service comes back", sh(ask, ok=False) == rows, f"{takes:.1f} s")
        for after in points(5, takes):
            lost()
            cut = killed(after, "service", "restore", "crashpg")
            half = sh(ask, ok=False)
            rc, out = pctl("service", "restore", "crashpg") if cut else (0, "")
            check(f"killed {after} s into the restore: the same command ends it", sh(ask, ok=False) == rows, out[-300:] if rc else "")
            check("  and until then it answered nothing or everything", half in ("", rows), half)
        left = [n for n in sh("docker ps -a --format '{{.Names}}'").split() if "crashpg" in n]
        check("nothing else of it is left", left == ["paas-svc-crashpg"], left)
    finally:
        pctl("service", "backup", "crashpg")
        rc, out = pctl("service", "delete", "crashpg", "--purge", "--confirm", "crashpg")
        check("the service is gone again", rc == 0, out[-300:] if rc else "")
        forget_backups()


def of(word: str) -> set[str]:
    """Every container, volume and network of that name, and every container that holds such a volume."""
    vols = sh(f"docker volume ls -q | grep {word} || true").split()
    out = {f"volume {v}" for v in vols}
    out |= {f"container {n}" for n in sh(f"docker ps -a --format '{{{{.Names}}}}' | grep {word} || true").split()}
    out |= {f"network {n}" for n in sh(f"docker network ls --format '{{{{.Name}}}}' | grep {word} || true").split()}
    return out | {f"container {n}" for v in vols for n in sh(f"docker ps -a --filter volume={v} --format '{{{{.Names}}}}'").split()}


def another_day() -> None:
    """The watchdog starts a service again three times within an hour, and each kill here stands for an accident of its own."""
    f = Path(f"{LIB}/watchdog.json")
    seen = json.loads(f.read_text()) if f.exists() else {}
    if seen.pop("_svc", None):
        f.write_text(json.dumps(seen))


def services() -> None:
    make = ("service", "create", "postgres", "cutdb", "--memory", "128m")
    ask = "docker exec paas-svc-cutdb psql -XqAt -U postgres -c "
    mine = {"container paas-svc-cutdb", "volume paas-svc-cutdb-data", "network paas-svc-cutdb"}

    def lost() -> None:
        """As if it had never been: an empty service cannot be purged without a backup."""
        sh("docker rm -f paas-svc-cutdb; docker volume rm paas-svc-cutdb-data; docker network rm paas-svc-cutdb; "
           f"rm -rf {LIB}/services/cutdb /etc/paas/services/cutdb {LIB}-ledger/making-create-cutdb.json", ok=False)
    try:
        repository()
        takes = seconds(*make)
        for after in points(5, takes):
            lost()
            killed(after, *make)
            rc, out = pctl(*make) if pctl("service", "show", "cutdb")[0] or "did not end" in pctl("doctor")[1] else (0, "")
            closed = sh(ask + "\"SELECT datacl::text NOT LIKE '%=Tc/%' FROM pg_database WHERE datname = 'postgres'\"", ok=False)
            check(f"killed {after} s into its creation: the same command ends it", rc == 0 and closed == "t" and of("cutdb") == mine,
                  out[-300:] if rc else (closed, of("cutdb") - mine))
        early = 0
        for after in (0.0, 0.2, 0.5, 1.0, 2.0):          # from its note on: the time before it is a service is short on a fast machine
            lost()
            killed(after, *make, once=f"{LIB}-ledger/making-create-cutdb.json")
            has = Path(f"{LIB}/services/cutdb/service.json").exists()         # from then on it is a service, and only its start is left
            began = bool(of("cutdb"))
            reconcile()
            early += began and not has
            if not has:
                check(f"killed {after} s after its first piece was noted: the next reconcile takes away what is no service yet", not of("cutdb"), of("cutdb"))
                continue
            left = of("cutdb")                           # its container may not have been made yet: nobody else starts half of a database
            rc, out = pctl(*make) if "its creation did not end" in pctl("doctor")[1] else (0, "")
            check(f"killed {after} s after its first piece was noted: it is a service, so nothing of it goes, and the same command ends it",
                  mine - {"container paas-svc-cutdb"} <= left and rc == 0 and of("cutdb") == mine, (left, out[-300:]))
        check("one of them had begun and was no service yet", early > 0)
        lost()
        rc, out = pctl(*make)
        sh(ask + "'CREATE TABLE t AS SELECT x FROM generate_series(1, 200000) x'")
        rc, out = pctl("service", "backup", "cutdb") if rc == 0 else (rc, out)
        check("a service, and its backup", rc == 0, out[-300:] if rc else "")
        takes = seconds("service", "drill", "cutdb")
        for after in points(4, takes):
            killed(after, "service", "drill", "cutdb")
            reconcile()
            check(f"killed {after} s into its drill: no copy of the data stays", of("cutdb") == mine, of("cutdb") - mine)
        rc, out = pctl("service", "pitr", "cutdb", "on")
        check("point-in-time recovery is on", rc == 0, out[-300:] if rc else "")
        mine.update(x for x in of("cutdb") if "-wal" in x)
        time.sleep(2)
        to = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        time.sleep(2)
        sh(ask + "'CREATE TABLE later(x int)'")
        back = ("service", "pitr", "cutdb", "restore", "--to", to)
        takes = seconds(*back)
        for after in points(4, takes):
            killed(after, *back)
            reconcile()
            check(f"killed {after} s into a recovery beside it: no copy of the data stays", of("cutdb") == mine, of("cutdb") - mine)
        check("the service itself was not touched", sh(ask + "'SELECT count(*) FROM t'", ok=False) == "200000")
        switch = ("service", "pitr", "cutdb")
        takes = seconds(*switch, "off")
        seconds(*switch, "on")
        for i, after in enumerate(points(6, takes)):          # its container is stopped, removed and made anew in between
            to = ("off", "on")[i % 2]
            stands = "docker inspect -f '{{.State.Running}}' paas-svc-cutdb"
            if i == 1:                                       # when the old container has ended and the new one is not there yet
                killed(0, *switch, to, once=lambda: sh(stands, ok=False) != "true")
            else:
                killed(after, *switch, to)
            another_day()
            for _ in range(6 if i != 1 else 0):              # each minute on a server; Docker may still be at the stop it was asked for
                time.sleep(2)
                pctl("watchdog")
                if (up := sh(ask + "'SELECT count(*) FROM t'", ok=False)) == "200000":
                    break
            if i != 1:                                       # once the command alone, before the watchdog came by (R14-316)
                check(f"killed {after} s into switching it {to}: the watchdog has the database up", up == "200000", up[-300:])
            else:
                check(f"killed while its container was made anew, switching it {to}: it does not run", sh(stands, ok=False) != "true")
            rc, out = pctl(*switch, to)
            now = sh(ask + "'SHOW archive_mode'", ok=False)
            check("and the same command ends it", now == to and (rc == 0 or "is not on" in out), (now, out[-300:]))
    finally:
        pctl("service", "pitr", "cutdb", "off")
        pctl("service", "backup", "cutdb")
        rc, out = pctl("service", "delete", "cutdb", "--purge", "--confirm", "cutdb")
        check("the service is gone again", rc == 0 and not of("cutdb"), out[-300:] if rc else of("cutdb"))
        forget_backups()


def seed() -> None:
    own = '[bindings.DATABASE_URL]\nservice = "upg"\nkind = "postgres"\n'
    copy = f'[env.qa]\nseed = "production"\nhosts = ["shop-qa.{DOMAIN}"]\n'

    def there(env: str) -> tuple:
        """The rows of its database, and the files of its volume."""
        rows = sh(f"docker exec paas-svc-upg psql -XqAt -U postgres -c 'SELECT count(*), sum(x) FROM big' shop_{env}", ok=False)
        at = sh(f"docker volume inspect -f '{{{{.Mountpoint}}}}' paas.shop.{env}.data", ok=False)
        return rows, sh(f"cd {at}/files && find . -type f -printf '%f %s\\n' | sort | sha256sum", ok=False) if at else ""

    def without() -> None:
        shop("1", extra=own)
        pctl("destroy", "shop", "qa", "--purge-volumes", "--yes")
        sh("docker exec paas-svc-upg psql -XqAt -U postgres -c 'DROP DATABASE IF EXISTS shop_qa WITH (FORCE)'", ok=False)
    try:
        shop("1", extra=own)
        reconcile()
        sh("docker exec paas-svc-upg psql -XqAt -U postgres -c 'CREATE TABLE big AS SELECT x FROM generate_series(1, 1500000) x' shop_production")
        at = Path(sh("docker volume inspect -f '{{.Mountpoint}}' paas.shop.production.data")) / "files"
        at.mkdir()
        for i in range(30_000):
            (at / f"{i}.txt").write_text(f"file {i}\n" * 20)
        want = there("production")
        shop("1", extra=own + copy)
        takes = seconds("reconcile")
        check("a new environment starts on a whole copy", there("qa") == want and not whole("shop", "qa"), (there("qa"), want, whole("shop", "qa")))
        for after in points(8, takes):
            without()
            shop("1", extra=own + copy)
            cut = killed(after, "reconcile")
            half = there("qa")
            reconcile()
            check(f"killed {after} s into its first deploy: the next one starts it on a whole copy", there("qa") == want and not whole("shop", "qa"),
                  (cut, half, there("qa"), want, whole("shop", "qa")))
        left = sh("docker exec paas-svc-upg psql -XqAt -U postgres -c \"SELECT datname FROM pg_database WHERE datname LIKE 'seeding%'\"")
        check("no half copy is left", not left, left)
        check("production was not touched", there("production") == want and not whole("shop"), whole("shop"))
    finally:
        remove("shop", "qa", "production")
        sh("for d in shop_qa shop_production; do docker exec paas-svc-upg psql -XqAt -U postgres -c \"DROP DATABASE IF EXISTS $d WITH (FORCE)\"; done",
           ok=False)


def commands() -> None:
    f, t = state() / "apps/hello/compose.yaml", state() / "apps/hello/paas.toml"
    good = f.read_text(), t.read_text()
    code = "import time; print('begin NAME', flush=True); time.sleep(SECS); print('end NAME', flush=True)"

    def due(value: str, secs: int = 8) -> str:
        """A release named so, whose command takes that long and says when it begins and when it has done its work."""
        t.write_text(good[1] + f'\n[release]\ncommand = ["python3", "-c", "{code.replace("NAME", value + RUN).replace("SECS", str(secs))}"]\n'
                     f'\n[jobs.nightly]\nschedule = "0 3 1 1 *"\ncommand = ["python3", "-c", "{code.replace("NAME", "job" + RUN).replace("SECS", "8")}"]\n')
        name(value)
        return value + RUN

    def at_work(kind: str) -> str:
        return sh(f"docker ps --filter label=paas.job={kind} --format '{{{{.Names}}}}'").strip()

    def started(kind: str, *args: str) -> subprocess.Popen:
        """`pctl ARGS`, in a terminal's process group of its own, once the container of its command works."""
        p = subprocess.Popen(["pctl", *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
        until = time.monotonic() + 60
        while not at_work(kind) and p.poll() is None and time.monotonic() < until:
            time.sleep(0.1)
        time.sleep(2)
        return p

    def ran(what: str) -> tuple[int, int]:
        """How often it began, and how often it did its work, by what it said itself."""
        said = sh("journalctl --sync; journalctl -t paas/hello/production/web --since -10min --no-pager -o cat", ok=False).splitlines()
        return said.count(f"begin {what}"), said.count(f"end {what}")

    def settled(what: str, value: str) -> None:
        bad, times = whole("hello"), ran(value)
        check(what, times == (1, 1) and called() == value.removesuffix(RUN) and not bad, bad or ("" if times == (1, 1) else f"began, ended: {times}"))

    reconcile()
    try:
        with Visitors() as v:
            for unit in ("paas-docker-guard", "docker"):
                value = due(f"anew-{unit[-5:]}")
                p = started("release", "reconcile")
                sh(f"systemctl reset-failed {unit}; systemctl restart {unit}")
                out = p.communicate(timeout=120)[0]
                settled(f"{unit} started anew in the middle of a release command: it goes on, once, and the release serves", value)
                check("  and pctl says so", p.returncode == 0, out[-300:] if p.returncode else "")
            value = due("orphan")
            p = started("release", "reconcile")
            os.killpg(p.pid, signal.SIGKILL)
            p.communicate()
            pctl("watchdog")
            check("pctl killed in the middle of a release command: the watchdog leaves it at work", at_work("release") or ran(value) == (1, 1))
            reconcile()
            settled("  and the next run waits for its end, and goes on", value)
            value = due("slow")
            limit = Path("/run/systemd/system/paas-reconcile.service.d/limit.conf")
            limit.parent.mkdir(parents=True, exist_ok=True)
            limit.write_text("[Service]\nTimeoutStartSec=4\n")
            sh("systemctl daemon-reload")
            try:
                sh("systemctl start paas-reconcile.service", ok=False)
                end = sh("systemctl show -p Result --value paas-reconcile.service").strip()
            finally:
                limit.unlink()
                sh("systemctl daemon-reload")
            settled("a release command that takes longer than the unit that deploys has: the unit gets the command's time", value)
            check("  and ends well", end == "success", end)
            since = int(time.time())
            sh("systemctl start paas-watchdog.service", ok=False)
            said = sh(f"journalctl -u paas-watchdog.service --since @{since} -o cat --no-pager", ok=False).splitlines()
            others = [ln for ln in said if "only permitted for main PID" in ln]
            check("  and nothing that a pass starts speaks to its unit", not others, others[0] if others else "")
            before = serves("hello")
            value = due("stopped", 25)          # its container may take ten seconds to stop, and a server that is busy longer
            p = started("release", "reconcile")
            os.killpg(p.pid, signal.SIGINT)
            p.communicate(timeout=60)
            for _ in range(2):
                reconcile()
            check("Ctrl-C in the middle of a release command: it waits for a person", ran(value) == (1, 0) and serves("hello") == before
                  and not at_work("release") and "interrupted" in pctl("release-step", "status", "hello", "production")[1],
                  "" if ran(value) == (1, 0) else f"began, ended: {ran(value)}")
            rc, out = pctl("release-step", "done", "hello", "production")
            reconcile()
            check("  and goes on when they say how it stands", called() == "stopped" and ran(value) == (1, 0) and not whole("hello"), out[-200:] if rc else "")
            p = started("nightly", "jobs", "run", "hello", "production", "nightly")
            os.killpg(p.pid, signal.SIGKILL)
            p.communicate()
            rc, out = pctl("jobs", "run", "hello", "production", "nightly")
            check("a job that goes on without its pctl: no other run starts beside it", "skipped" in out and ran("job" + RUN)[0] == 1,
                  "" if "skipped" in out else out[-200:])
            time.sleep(8)
            pctl("jobs", "run", "hello", "production", "nightly")
            rows = [json.loads(x)["result"] for x in (LIB / "apps/hello/production/jobs/nightly.jsonl").read_text().splitlines()]
            good_end = ["started", "skipped", "ok", "started", "ok"]
            check("  and when it has ended that is written down, and the next one runs", rows[-5:] == good_end and ran("job" + RUN) == (2, 2),
                  "" if rows[-5:] == good_end else str(rows[-5:]))
        v.judge()
    finally:
        f.write_text(good[0])
        t.write_text(good[1])
        push("crash: hello as it was")
        reconcile()


def disk() -> None:
    f, big = state() / "apps/hello/compose.yaml", LIB / ".crash-test-fill"
    good = f.read_text()
    reconcile()
    before, old = called(), serves("hello")
    free = shutil.disk_usage(LIB).free
    if free > 60 << 30:
        raise RuntimeError(f"{free >> 30} GB are free under {LIB}: this case fills the disk of a small throw-away machine only")
    try:
        name("roomless")
        with Visitors() as v:
            sh(f"fallocate -l {max(free - (1 << 20), 1)} {big} || true; dd if=/dev/zero of={big}.more bs=4k 2>/dev/null || true; sync")
            print(f"      {shutil.disk_usage(LIB).free} bytes free under {LIB}", flush=True)
            for _ in range(2):
                rc, out = pctl("reconcile")
            check("a full disk is said, not hidden", rc != 0 or "disk is full" in out, out[-300:])
            check("the release before it goes on serving", called() == before and serves("hello") == old and old in releases("hello"))
            for p in ("status", "doctor"):
                r, said = pctl(p)
                check(f"pctl {p} still answers", bool(said) and "Traceback" not in said, said[-200:] if "Traceback" in said else "")
            for p in (big, Path(f"{big}.more")):
                p.unlink(missing_ok=True)
            reconcile()
            bad = whole("hello")
            check("with room again the next run brings the release", called() == "roomless" and not bad, bad)
            check("every record can be read", not unreadable(), unreadable()[:3])
        v.judge()
    finally:
        for p in (big, Path(f"{big}.more")):
            p.unlink(missing_ok=True)
        f.write_text(good)
        push("crash: hello as it was")
        reconcile()


def silent() -> None:
    f, conf = state() / "apps/hello/compose.yaml", Path("/etc/paas/platform.toml")
    good, was = f.read_text(), conf.read_text()
    reconcile()
    pctl("watchdog")                                       # room for what the apps print, in the pipes of the containers that run
    daemon = int(sh("systemctl show -p MainPID --value docker.service"))
    before = sh("docker ps -q --no-trunc | sort")
    said: dict = {}

    def ask(*cmd: str) -> None:
        t = time.monotonic()
        rc, out = pctl(*cmd)
        said[cmd[0]] = (rc, out, time.monotonic() - t)
    try:
        conf.write_text(re.sub(r"(?m)^\[platform\]$", "[platform]\ndocker_restart_after = 1", was, count=1))
        name("after-silence")
        with Visitors() as v:
            os.kill(daemon, signal.SIGSTOP)
            try:
                asked = [threading.Thread(target=ask, args=(c,)) for c in ("status", "doctor", "reconcile", "watchdog")]
                for t in asked:
                    t.start()
                for t in asked:
                    t.join()
                end = time.monotonic() + 600
                while v.asked < 2000 and time.monotonic() < end:
                    time.sleep(1)
                check("an app prints on while nobody reads it", v.asked >= 2000, f"{v.asked} requests")     # 1,162 until 0.26 (R14-71)
                rc, out = pctl("watchdog")
                now = int(sh("systemctl show -p MainPID --value docker.service"))
                check("the watchdog starts it again, and every container stayed", now not in (0, daemon) and rc == 0
                      and set(before.split()) <= set(sh("docker ps -q --no-trunc").split()), f"exit {rc}: {out[-200:]}" if rc else "")
            finally:
                with contextlib.suppress(ProcessLookupError):
                    os.kill(daemon, signal.SIGCONT)
        for c, within in (("status", 45), ("watchdog", 45), ("doctor", 150), ("reconcile", 100)):      # 15 minutes each until 0.26
            rc, out, took = said[c]
            check(f"pctl {c} says that Docker does not answer", re.search("Docker (does|did) not answer", out) and "Traceback" not in out
                  and took < within, f"{took:.0f} s" + ("" if took < within else f": {out[-300:]}"))
        v.judge()
        reconcile()
        bad = whole("hello")
        check("the next run goes on where it had stopped", called() == "after-silence" and not bad, bad)
        silent_git()
    finally:
        conf.write_text(was)
        f.write_text(good)
        push("crash: hello as it was")
        reconcile()


def silent_git() -> None:
    """The state repository's server takes the connection and says nothing: the pass ends in its time, with what is here, and
    a person who takes the lock meanwhile does not wait for it (R14-70)."""
    conf = Path("/etc/paas/platform.toml")
    was, took = conf.read_text(), {}
    with socket.create_server(("127.0.0.1", 0), backlog=64) as s, Visitors() as v:
        conf.write_text(re.sub(r"(?m)^repo_url\s*=.*$", f'repo_url = "https://127.0.0.1:{s.getsockname()[1]}/state.git"', was))

        def passes() -> None:
            t = time.monotonic()
            took["reconcile"] = (*pctl("reconcile"), time.monotonic() - t)
        try:
            one = threading.Thread(target=passes)
            one.start()
            time.sleep(3)
            t = time.monotonic()
            pctl("resume", "hello", "production")
            waited = time.monotonic() - t
            one.join()
        finally:
            conf.write_text(was)
    rc, out, sec = took["reconcile"]
    check("a Git server that does not answer: the pass says so and ends", rc == 1 and "127.0.0.1 did not answer" in out
          and "Traceback" not in out and sec < 100, f"{sec:.0f} s: {out[-200:]}")
    check("  and nobody waits behind it", waited < 20, f"{waited:.0f} s")
    v.judge()


def unreadable() -> list[str]:
    """JSON records of the platform that do not parse: a torn write."""
    bad = []
    for p in [*LIB.rglob("*.json"), *Path("/etc/paas").rglob("*.json")]:
        if "/releases/" in str(p) or not p.is_file():
            continue
        try:
            json.loads(p.read_text())
        except (OSError, ValueError) as e:
            bad.append(f"{p}: {type(e).__name__}")
    return bad


def own_clone() -> None:
    """The test's own clone, made anew from the server's repository. Plain git and this script write it without flushing, so the
    power cut before may have left empty files in it: what is tested is the server's side."""
    st, new = state(), state().with_name(state().name + ".new")
    shutil.rmtree(new, ignore_errors=True)
    sh(f'git clone -q "$(git config -f {st}/.git/config remote.origin.url)" {new} && cp {st}/.git/config {new}/.git/config')
    shutil.rmtree(st)
    new.rename(st)


def load() -> None:
    """Release after release; the last one that ended is written down, on the disk, before the next one begins."""
    own_clone()
    POWER.parent.mkdir(parents=True, exist_ok=True)
    first = int((re.search(r"APP_NAME: power-(\d+)", (state() / "apps/hello/compose.yaml").read_text()) or [0, 0])[1]) + 1
    psql("DROP TABLE IF EXISTS cut; CREATE TABLE cut(x int)", "dbapp_production")
    POWER.unlink(missing_ok=True)
    for i in range(first, first + 10_000):
        psql(f"INSERT INTO cut VALUES ({i})", "dbapp_production")
        name(f"power-{i}")
        reconcile()
        if called() == f"power-{i}":
            with open(POWER, "w") as f:
                json.dump({"ended": i, "release": serves("hello")}, f)
                f.flush()
                os.fsync(f.fileno())


def longest_gap(until: float) -> float:
    """Seconds without an answer at a stretch, until the server's start is over (paas-boot stays `active` then). Docker brings the
    old proxy back at once, and the first start after an upgrade makes it anew: its file is another one."""
    longest, seen = 0.0, time.monotonic()
    while time.monotonic() < until:
        over = sh("systemctl show -p ActiveState --value paas-boot.service", ok=False) in ("active", "failed")
        if called():
            longest, seen = max(longest, time.monotonic() - seen), time.monotonic()
            if over:
                break
        time.sleep(0.2)
    return round(max(longest, time.monotonic() - seen), 1)


def after() -> None:
    done = json.loads(POWER.read_text())
    end = time.monotonic() + 240
    while not (first := called()) and time.monotonic() < end:
        time.sleep(1)
    now = re.search(r"power-(\d+)", first)
    check("the app serves again by itself", now, first)
    gap = longest_gap(end)
    check("and goes on serving while the server's start goes on", gap < 5, f"{gap} s without an answer")
    check("a release that had ended is not lost", now and int(now[1]) >= done["ended"], f"{now and now[1]} serves, {done['ended']} had ended")
    check("every record can be read", not unreadable(), unreadable()[:3])
    git = sh(f"git -C {LIB}-git/repo fsck --no-dangling 2>&1 || true; git -C /srv/git/state.git fsck --no-dangling 2>&1 || true", ok=False)
    check("the state repositories are whole", "error" not in git and "fatal" not in git and "missing" not in git, git[-300:])
    rows = psql("SELECT count(*) = max(x) - min(x) + 1 AND max(x) >= " + str(done["ended"]) + " FROM cut", "dbapp_production")
    check("no committed row is missing", rows == "t", rows)
    reconcile()
    bad = whole("hello")
    asked = sh(f'git -C "$(git -C {state()} config remote.origin.url)" show main:apps/hello/compose.yaml')
    want = re.search(r"APP_NAME: (\S+?)(?:-run\d+)?\s", asked + "\n")[1]
    check("the next run ends what was cut off", called() == want and not bad, bad or called())


CASES = {f.__name__: f for f in (deploys, canary, removal, restore, services, seed, commands, disk, silent, load, after)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("cases", nargs="+", choices=list(CASES))
    ap.add_argument("--state", type=Path, default=state(), help="a clone of the state repository that can push")
    args = ap.parse_args()
    for f in (push, shop, remove):               # the tools of day2-guest.py read their own module's STATE
        f.__globals__["STATE"] = args.state
    G["STATE"] = args.state
    os.umask(0o022)
    active = [t for t in UNITS if sh(f"systemctl is-active {t}", ok=False) == "active"]
    sh("systemctl stop " + " ".join(UNITS) + "; while [ \"$(systemctl show -p ActiveState --value paas-reconcile.service)\" = activating ]; do sleep 1; done", ok=False)
    try:
        for c in args.cases:
            print(f"{c}:", flush=True)
            try:
                CASES[c]()
            except Exception as e:  # noqa: BLE001 - a case that broke is a failed check; the others still run
                check(f"{c} ran to its end", False, f"{type(e).__name__}: {str(e)[:600]}")
    finally:
        if active:
            sh("systemctl start " + " ".join(active), ok=False)
    print(f"{len(FAILED)} check(s) failed" if FAILED else "all checks passed", flush=True)
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
