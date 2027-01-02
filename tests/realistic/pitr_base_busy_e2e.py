#!/usr/bin/env python3
"""A point-in-time recovery base backup taken while the database keeps writing, against real PostgreSQL (R9-7).

    sudo python3 tests/realistic/pitr_base_busy_e2e.py [--image REF] [--mib 192]

Up to 0.21.0 `pitr.base_backup` ran `pg_basebackup -X fetch`: the WAL written during the backup is fetched at its end,
and PostgreSQL's documentation says the backup fails when the server has removed it by then. The engine keeps no
WAL for it (no wal_keep_size, no slot), so any checkpoint during the backup can remove its first segment, and the
longer the backup (the larger the database), the surer that is. Found by tools/bench/pitr_restore.py at 1.3 GiB.

The service is laid out as tests/realistic/pitr_e2e.py lays it out. MIB of rows are loaded, then a writer inserts
rows and asks for a checkpoint and a segment switch every second while the base backup runs:

  checkpoint_at_the_start  before that, two base backups with a checkpoint at the one moment that hurts: after PostgreSQL has named the
              segment the backup starts in, and before pg_basebackup's second connection. Both finish and leave no replication
              slot (up to 0.27.0 both failed: "requested WAL segment ... has already been removed", R15-144)
  busy_base   the base backup finishes while the writer runs
  restorable  a restore to a moment after that base, which must use it (it is the newest), brings back exactly the
              rows committed by then
  self_contained  that base alone, unpacked as pitr.restore unpacks it (pitr.unpack_base_sh) and started with an
              archive that has nothing (restore_command = false, recovery_target = immediate), reaches a consistent
              state and opens with every row loaded before the backup: the WAL written during the backup travels with
              it, as it did with "-X fetch"
  behind      the archiver is behind: a restore to a moment whose last rows are not archived yet is refused, and gives all
              of them once they are (up to 0.27.0 it gave what there was, and said that nothing more had been written, R15-145)
`--skip-streamed-wal` is the control for self_contained: pitr.unpack_base_sh is replaced by one that unpacks only
base.tar.gz, and self_contained must then fail (restore, which can read the archive, still passes).
One line of JSON per check; exit 1 on any failure.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import pctl  # noqa: E402
import pitr  # noqa: E402
import services as svc  # noqa: E402

NAME = "pitrbusy"
RESULTS: list[dict] = []
_real_run = pctl.run


def run(args, **kw):            # json-file instead of journald (no journald in a container); nothing else changes
    a = list(args)
    if a[:2] == ["docker", "run"] and "--log-driver" in a:
        i = a.index("--log-driver")
        a[i + 1] = "json-file"
        if "--log-opt" in a:
            j = a.index("--log-opt")
            del a[j:j + 2]
    return _real_run(a, **kw)


pctl.run = run


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1], default=str), flush=True)


def sh(*a, **k):
    return subprocess.run(list(a), capture_output=True, text=True, **k)


def cleanup():
    for c in (svc.container(NAME), f"paas-svc-{NAME}-pitr"):
        sh("docker", "rm", "-f", c)
    for v in sh("docker", "volume", "ls", "-q", "--filter", f"label=paas.service-name={NAME}").stdout.split():
        sh("docker", "volume", "rm", "-f", v)
    sh("docker", "network", "rm", f"paas-svc-{NAME}")


def self_contained(rec: dict, base: dict, loaded: int) -> None:
    """Start an engine on the base alone, with no archive to read from, and count the rows loaded before it."""
    data, vol, cname = "/var/lib/postgresql/data", f"paas-svc-{NAME}-selfcheck", f"paas-svc-{NAME}-selfcheck"
    sh("docker", "rm", "-f", cname)
    sh("docker", "volume", "create", "--label", f"paas.service-name={NAME}", vol, check=True)
    sh("docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "-v", f"{vol}:/d",
       "--entrypoint", "chown", rec["image"], "70:70", "/d", check=True)
    bdir = f"{pitr.MOUNT}/{pitr.BASE_DIR}/{base['id']}"
    u = sh("docker", "run", "--rm", "--network", "none", "--user", "70:70", "--cap-drop", "ALL", "-v", f"{vol}:{data}",
           "-v", f"{pitr.volume(NAME)}:{pitr.MOUNT}:ro", "--entrypoint", "sh", rec["image"], "-c",
           f"chmod 700 {data} && {pitr.unpack_base_sh(bdir, data)} && touch {data}/recovery.signal && "
           f"rm -f {data}/postmaster.pid && {{ ls {data}/pg_wal | grep -c '^[0-9A-F]\\{{24\\}}$'; true; }}")
    streamed = int((u.stdout.strip().splitlines() or ["0"])[-1] or 0) if u.returncode == 0 else 0
    sh("docker", "run", "-d", "--name", cname, "--network", "none", "--user", "70:70", "-v", f"{vol}:{data}",
       rec["image"], "postgres", "-c", "archive_mode=off", "-c", "listen_addresses=", "-c", "restore_command=false",
       "-c", "recovery_target=immediate", "-c", "recovery_target_action=promote", check=True)
    rows, log = None, ""
    for _ in range(120):
        q = sh("docker", "exec", cname, "psql", "-U", "postgres", "-d", "app", "-tAc",
               "SELECT pg_is_in_recovery()::text || ' ' || count(*) FROM blob")
        if q.returncode == 0 and q.stdout.strip().startswith("false "):
            rows = int(q.stdout.split()[1])
            break
        if sh("docker", "inspect", "-f", "{{.State.Running}}", cname).stdout.strip() != "true":
            break
        time.sleep(1)
    if rows is None:
        log = (sh("docker", "logs", "--tail", "5", cname).stderr or "")[-400:]
    check("self_contained", u.returncode == 0 and rows is not None and rows >= loaded, streamed_segments=streamed,
          rows=rows, loaded_before=loaded, unpack_error=(u.stderr or "")[-200:] if u.returncode else None, log=log or None)
    sh("docker", "rm", "-f", cname)
    sh("docker", "volume", "rm", "-f", vol)


class Session:
    """One connection that stays open: it goes on while the engine takes no new one."""
    def __init__(self, container: str):
        self.p = subprocess.Popen(["docker", "exec", "-i", container, "psql", "-qAt", "-U", "postgres"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True, bufsize=1)

    def ask(self, sql: str) -> str:
        self.p.stdin.write(sql + "\n\\echo <end>\n")
        self.p.stdin.flush()
        return "".join(iter(self.p.stdout.readline, "<end>\n")).strip()

    def close(self) -> None:
        self.p.stdin.close()
        self.p.wait(20)


WAITING = "SELECT count(*) FROM pg_ls_archive_statusdir() WHERE name LIKE '%.ready';"


def until(said, seconds: float = 60) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if said():
            return True
        time.sleep(0.005)
    return False


def checkpoint_at_the_start(rec: dict, backup, X) -> None:
    """The engine takes no new connection from the moment the base backup's first one is there until PostgreSQL has named the segment it starts in, that
    segment is archived and two checkpoints have been made. pg_basebackup's second connection, which up to 0.27.0 made the slot, comes after that."""
    pid = int(sh("docker", "inspect", "-f", "{{.State.Pid}}", rec["container"], check=True).stdout)
    s, caught, errors, left = Session(rec["container"]), 0, [], ""
    phase = lambda: s.ask("SELECT phase FROM pg_stat_progress_basebackup;")  # noqa: E731
    try:
        for _ in range(8):
            X("UPDATE blob SET body = body || 'x' WHERE id <= 24576;", db="app")        # so that the backup's own checkpoint takes a moment
            said: dict = {}

            def go(said=said):
                try:
                    said["base"] = backup()
                except pitr.PitrError as e:
                    said["error"] = str(e)[-300:]
            t = threading.Thread(target=go)
            t.start()
            until(lambda: phase() or not t.is_alive())
            os.kill(pid, signal.SIGSTOP)
            try:
                if phase() == "waiting for checkpoint to finish":
                    caught += until(lambda: phase() != "waiting for checkpoint to finish")
                    s.ask("SELECT pg_switch_wal();")
                    until(lambda: s.ask(WAITING) == "0")
                    s.ask("CHECKPOINT; CHECKPOINT;")
            finally:
                os.kill(pid, signal.SIGCONT)
            t.join(300)
            errors += [said["error"]] if "error" in said else []
            if caught >= 2:
                break
        left = s.ask("SELECT count(*) FROM pg_replication_slots;")
    finally:
        s.close()
    check("checkpoint_at_the_start", caught >= 2 and not errors and left == "0", caught=caught, failed=len(errors), error=errors[:1], slots_left=left)


def behind(rec: dict, ctx, X) -> None:
    """The archiver stands still; a row is written; then it copies an older segment. What is asked for is the moment after the row."""
    s = Session(rec["container"])
    host = lambda: next(ln.split()[0] for ln in sh("docker", "top", rec["container"], "-eo", "pid,args", check=True).stdout.splitlines() if "postgres: archiver" in ln)  # noqa: E731
    pid = int(host())
    os.kill(pid, signal.SIGSTOP)
    try:
        X("CREATE TABLE late (x int); INSERT INTO late VALUES (1);", db="app")
        older = s.ask("SELECT pg_walfile_name(pg_switch_wal());")
        X("INSERT INTO late VALUES (2);", db="app")
        time.sleep(1.2)
        target = dt.datetime.now(dt.timezone.utc)
        time.sleep(1.2)
        sh("docker", "exec", "-w", svc.CATALOG["postgres"]["data"], rec["container"], "sh", "-c",
           pitr.ARCHIVE_COMMAND.replace("%p", f"pg_wal/{older}").replace("%f", older), check=True)
        try:
            r = pitr.restore(svc, pctl, ctx, NAME, pitr.iso(target), database="app", who="e2e")
            said, rows = "", X("SELECT count(*) FROM late", db=r["copy"]["into"]).strip()
        except pitr.PitrError as e:
            said, rows = str(e), None
    finally:
        os.kill(pid, signal.SIGCONT)
        s.close()
    until(lambda: X(WAITING).strip() == "0", 120)
    r = pitr.restore(svc, pctl, ctx, NAME, pitr.iso(target), database="app", who="e2e")
    after = X("SELECT count(*) FROM late", db=r["copy"]["into"]).strip()
    check("behind", bool(said) and rows is None and after == "2", said=said[-300:], rows_without_a_word=rows, rows_afterwards=after)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default="mirror.gcr.io/library/postgres:17-alpine")
    ap.add_argument("--mib", type=int, default=192)
    ap.add_argument("--skip-streamed-wal", action="store_true", help="control: unpack base.tar.gz only")
    a = ap.parse_args()
    if a.skip_streamed_wal:
        pitr.unpack_base_sh = lambda bdir, data: f"tar -xzf {bdir}/base.tar.gz -C {data}"
    if sh("docker", "image", "inspect", a.image).returncode:
        sh("docker", "pull", "-q", a.image, check=True)
    names = json.loads(sh("docker", "image", "inspect", a.image, "--format", "{{json .RepoDigests}}", check=True).stdout)
    digest = next(n for n in names if n.startswith(re.split("[:@]", a.image)[0] + "@"))       # not the name that an import gave it in the server's own registry
    svc.IMAGE_REPOS["postgres"] = digest.split("@")[0]
    image = a.image if "@" in a.image else f"{a.image}@{digest.split('@')[1]}"
    tmp = Path(tempfile.mkdtemp(prefix="paas-pitr-busy-"))
    conf = tmp / "platform.toml"
    conf.write_text(f'[platform]\nstate_dir = "{tmp}/state"\nrun_dir = "{tmp}/run"\nrepo_dir = "{tmp}/repo"\n'
                    'domain = "example.test"\nmemory_budget = "4g"\n')
    ctx = pctl.Ctx(conf)
    ctx.event = lambda kind, **kv: None
    cleanup()
    cat = svc.CATALOG["postgres"]
    subnet = "172.30.203.0/24"
    rec = {"name": NAME, "kind": "postgres", "image": image, "version": cat["version"], "major": cat["major"],
           "memory": "512m", "cpus": 2.0, "network": f"paas-svc-{NAME}", "subnet": subnet, "ip": "172.30.203.10",
           "volume": f"paas-svc-{NAME}-data", "container": svc.container(NAME), "protected": True, "created": pctl.iso(),
           "by": "e2e", "databases": {}, "mode": "store"}
    try:
        labels = ["--label", "paas.platform=true", "--label", "paas.stateful=postgres", "--label", f"paas.service-name={NAME}"]
        sh("docker", "network", "create", "--internal", "--subnet", subnet, *labels, rec["network"], check=True)
        sh("docker", "volume", "create", *labels, rec["volume"], check=True)
        sh("docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "-v",
           f"{rec['volume']}:/d", "--entrypoint", "chown", image, "70:70", "/d", check=True)
        init = ("set -e; initdb -D /var/lib/postgresql/data -U postgres --auth-local=trust --auth-host=scram-sha-256 "
                "--pwfile=/dev/stdin -E UTF8 --no-locale --data-checksums >/dev/null; "
                "printf '%s' \"$HBA\" > /var/lib/postgresql/data/pg_hba.conf")
        sh("docker", "run", "--rm", "-i", "--network", "none", "--user", "70:70", "--cap-drop", "ALL", "-e",
           f"HBA={svc.PG_HBA}", "-v", f"{rec['volume']}:{cat['data']}", "--entrypoint", "sh", image, "-c", init,
           input="adminpw\n", check=True)
        svc.save(pctl, ctx, rec)
        svc.start(pctl, ctx, NAME)
        X = lambda sql, db="postgres", timeout=3600: svc._exec(pctl, rec, f'SET search_path = "$user", public; {sql}', db=db, timeout=timeout)  # noqa: E731
        X('CREATE ROLE "app" LOGIN PASSWORD \'pw\'; CREATE DATABASE "app" OWNER "app";')
        cur = svc.load(ctx, NAME)
        cur["databases"]["app"] = {"role": "app", "created": pctl.iso(), "checks": []}
        svc.save(pctl, ctx, cur)
        pitr.enable(svc, pctl, ctx, NAME, keep_days=7, who="e2e")
        rec = svc.load(ctx, NAME)
        X('SET ROLE "app"; CREATE TABLE blob (id bigint PRIMARY KEY, body text NOT NULL);', db="app")
        n = a.mib * 1024
        X(f'SET ROLE "app"; INSERT INTO blob SELECT g, (SELECT string_agg(md5(g::text || i::text), \'\') '
          f'FROM generate_series(1, 32) i) FROM generate_series(1, {n}) g;', db="app")

        checkpoint_at_the_start(rec, lambda: pitr.base_backup(svc, pctl, ctx, NAME), X)
        stop = threading.Event()
        written = {"rows": n, "batches": 0, "errors": 0}

        def writer():
            nxt = n
            while not stop.is_set():
                try:
                    X(f'SET ROLE "app"; INSERT INTO blob SELECT g, repeat(md5(g::text), 32) '
                      f'FROM generate_series({nxt + 1}, {nxt + 4096}) g;', db="app")
                    nxt += 4096
                    written["rows"], written["batches"] = nxt, written["batches"] + 1
                    X("SELECT pg_switch_wal(); CHECKPOINT;")
                except Exception:  # noqa: BLE001 - counted
                    written["errors"] += 1
                time.sleep(1)
        t = threading.Thread(target=writer, daemon=True)
        t.start()
        time.sleep(3)
        err, base = None, None
        try:
            base = pitr.base_backup(svc, pctl, ctx, NAME)
        except pitr.PitrError as e:
            err = str(e)[-300:]
        stop.set()
        t.join(30)
        check("busy_base", err is None, error=err, base=(base or {}).get("id"), seconds=(base or {}).get("seconds"),
              writer_batches=written["batches"], writer_errors=written["errors"])
        if base:
            self_contained(rec, base, n)
            time.sleep(1.2)
            target = dt.datetime.now(dt.timezone.utc)
            time.sleep(1.2)
            want = int(X("SELECT count(*) FROM blob", db="app").strip())
            X("CREATE TABLE IF NOT EXISTS e2e_tick (t timestamptz); INSERT INTO e2e_tick VALUES (now());")
            n0 = json.loads(X(pitr.ARCHIVER_SQL).strip())["archived"]
            X("SELECT pg_switch_wal();")
            for _ in range(120):
                if json.loads(X(pitr.ARCHIVER_SQL).strip())["archived"] > n0:
                    break
                time.sleep(1)
            r = pitr.restore(svc, pctl, ctx, NAME, pitr.iso(target), who="e2e")
            got = r["databases"]["app"]["rows"]
            check("restorable", r["base"] == base["id"] and got == want, base=r["base"], rows=got, want=want,
                  seconds=r["seconds_to_recover"])
            behind(rec, ctx, X)
        else:
            check("self_contained", False, why="no base backup")
            check("restorable", False, why="no base backup")
    finally:
        cleanup()
    return 0 if all(r["ok"] for r in RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
