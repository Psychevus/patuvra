#!/usr/bin/env python3
"""Point-in-time recovery of a managed PostgreSQL service against a real Docker daemon (docs/pitr.md).

    sudo python3 tests/realistic/pitr_e2e.py [--image REF]

The service is laid out the way `pctl service create postgres` lays it out (its own internal network and volume,
initdb with checksums, the platform's pg_hba, the engine started from services.run_args); only Docker's log driver
is json-file here (no journald in a container). One line of JSON per check, exit 1 on any failure:

  on          turning it on restarts the engine with archiving into its own volume and takes a first base backup
  archiving   segments reach the archive, pg_stat_archiver reports no failure, the archive volume is labelled for
              the host backup
  past        a restore to a moment between two batches of rows brings back exactly the first batch; the live
              service is untouched; the recovery engine ran with no network and the archive read-only
  beside      --database copies the recovered database beside the live one (<db>_at_<time>), owned by the app's role
  replace     --replace puts the recovered database in place of the live one, keeps the live one as
              <db>_before_<time> with connections off; the app's role can use the new one at once
  cut-off     (0.19) a replace killed half way (after the rename, while the copy loads) leaves the app's database
              unusable; resume() puts it back exactly as it was, connections on, and the journal is gone
  refusals    a time in the future, a time before the first base backup, a time without a zone, --replace without
              the typed name
  status      the window runs from the base backup to the newest segment; no findings
  compressed  (0.26) segments are stored compressed, and an archive with plain segments of an earlier version restores
  quiet       (0.26) a time after the last commit but inside the window brings back the state of that commit
  schedules   (0.26) scheduled jobs (cron.job rows) are off in the copy beside the live database, on in the live one
  keep-days   (0.26) changing how many days are kept restarts nothing and takes no new base
  hole        (0.26) one lost segment splits the window, is a finding, and a time in the hole is refused at once
  prune       a nightly maintain keeps the newest base and removes nothing it needs
  drop        a copy a restore made can be dropped by name, a bound database cannot
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import pctl  # noqa: E402
import pitr  # noqa: E402
import services as svc  # noqa: E402

RESULTS: list[dict] = []
NAME = "pitre2e"


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1], default=str), flush=True)


_real_run = pctl.run


def run(args, **kw):            # json-file instead of journald (no journald in this container); nothing else changes
    a = list(args)
    if a[:2] == ["docker", "run"] and "--log-driver" in a:
        i = a.index("--log-driver")
        a[i + 1] = "json-file"
        if "--log-opt" in a:
            j = a.index("--log-opt")
            del a[j:j + 2]
    return _real_run(a, **kw)


pctl.run = run


def sh(*a, **k):
    return subprocess.run(list(a), capture_output=True, text=True, **k)


def cleanup():
    for c in (svc.container(NAME), f"paas-svc-{NAME}-pitr"):
        sh("docker", "rm", "-f", c)
    for v in sh("docker", "volume", "ls", "-q", "--filter", f"label=paas.service-name={NAME}").stdout.split():
        sh("docker", "volume", "rm", "-f", v)
    sh("docker", "network", "rm", f"paas-svc-{NAME}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default="mirror.gcr.io/library/postgres:17-alpine")
    a = ap.parse_args()
    if sh("docker", "image", "inspect", a.image).returncode:
        sh("docker", "pull", "-q", a.image, check=True)
    names = json.loads(sh("docker", "image", "inspect", a.image, "--format", "{{json .RepoDigests}}", check=True).stdout)
    digest = next(n for n in names if n.startswith(re.split("[:@]", a.image)[0] + "@"))       # not the name that an import gave it in the server's own registry
    # a record must be pinned (0.20, R7-3); pulled through a mirror here, so the record names the mirror's repository
    # (fixture only: the docker.io rule itself is unit-tested in test_broker_planted)
    svc.IMAGE_REPOS["postgres"] = digest.split("@")[0]
    image = a.image if "@" in a.image else f"{a.image}@{digest.split('@')[1]}"
    tmp = Path(tempfile.mkdtemp(prefix="paas-pitr-e2e-"))
    conf = tmp / "platform.toml"
    conf.write_text(f'[platform]\nstate_dir = "{tmp}/state"\nrun_dir = "{tmp}/run"\nrepo_dir = "{tmp}/repo"\n'
                    'domain = "example.test"\nmemory_budget = "4g"\n')
    ctx = pctl.Ctx(conf)
    events = []
    ctx.event = lambda kind, **kv: events.append((kind, kv))
    cleanup()
    cat = svc.CATALOG["postgres"]
    subnet = "172.30.201.0/24"
    rec = {"name": NAME, "kind": "postgres", "image": image, "version": cat["version"], "major": cat["major"], "memory": "256m",
           "cpus": 1.0, "network": f"paas-svc-{NAME}", "subnet": subnet, "ip": "172.30.201.10", "volume": f"paas-svc-{NAME}-data",
           "container": svc.container(NAME), "protected": True, "created": pctl.iso(), "by": "e2e", "databases": {}, "mode": "store"}
    try:
        labels = ["--label", "paas.platform=true", "--label", "paas.stateful=postgres", "--label", f"paas.service-name={NAME}"]
        sh("docker", "network", "create", "--internal", "--subnet", subnet, *labels, rec["network"], check=True)
        sh("docker", "volume", "create", *labels, rec["volume"], check=True)
        sh("docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "-v", f"{rec['volume']}:/d",
           "--entrypoint", "chown", image, "70:70", "/d", check=True)
        init = ("set -e; initdb -D /var/lib/postgresql/data -U postgres --auth-local=trust --auth-host=scram-sha-256 "
                "--pwfile=/dev/stdin -E UTF8 --no-locale --data-checksums >/dev/null; "
                "printf '%s' \"$HBA\" > /var/lib/postgresql/data/pg_hba.conf")
        sh("docker", "run", "--rm", "-i", "--network", "none", "--user", "70:70", "--cap-drop", "ALL", "-e", f"HBA={svc.PG_HBA}",
           "-v", f"{rec['volume']}:{cat['data']}", "--entrypoint", "sh", image, "-c", init, input="adminpw\n", check=True)
        svc.save(pctl, ctx, rec)
        svc.start(pctl, ctx, NAME)
        X = lambda sql, db="postgres": svc._exec(pctl, rec, f'SET search_path = "$user", public; {sql}', db=db)  # noqa: E731
        X('CREATE ROLE "shop_production" LOGIN PASSWORD \'pw\'; CREATE DATABASE "shop_production" OWNER "shop_production";'
          'REVOKE ALL ON DATABASE "shop_production" FROM PUBLIC; GRANT CONNECT, TEMPORARY ON DATABASE "shop_production" TO "shop_production";')
        cur = svc.load(ctx, NAME)
        cur["databases"]["shop_production"] = {"role": "shop_production", "created": pctl.iso(), "checks": []}
        svc.save(pctl, ctx, cur)

        r = pitr.enable(svc, pctl, ctx, NAME, keep_days=7, who="e2e")
        cmd = " ".join(json.loads(sh("docker", "inspect", "-f", "{{json .Config.Cmd}}", rec["container"]).stdout))
        check("on", r["restarted"] and r["base"]["start_wal"] and "archive_mode=on" in cmd and "archive_timeout=60" in cmd,
              base=r["base"]["id"])
        rec = svc.load(ctx, NAME)
        X('SET ROLE "shop_production"; CREATE TABLE orders (id serial PRIMARY KEY, total int);'
          'INSERT INTO orders (total) SELECT g FROM generate_series(1, 100) g;', db="shop_production")
        time.sleep(1.5)
        t_a = dt.datetime.now(dt.timezone.utc)
        time.sleep(1.5)
        X('SET ROLE "shop_production"; INSERT INTO orders (total) SELECT g FROM generate_series(101, 250) g;', db="shop_production")
        time.sleep(1.5)
        t_b = dt.datetime.now(dt.timezone.utc)
        time.sleep(1.5)
        X('SET ROLE "shop_production"; DELETE FROM orders;', db="shop_production")       # the accident
        X("SELECT pg_switch_wal();")
        root = pitr._mount(pctl, rec)
        for _ in range(30):                              # the segments themselves: PostgreSQL's own count has the base's .backup file in it
            if len(pitr.segments(root)) >= 3:
                break
            time.sleep(1)
        ar = json.loads(X(pitr.ARCHIVER_SQL).strip())
        vol_labels = json.loads(sh("docker", "volume", "inspect", pitr.volume(NAME)).stdout)[0]["Labels"]
        check("archiving", ar["failed"] == 0 and len(pitr.segments(root)) >= 3 and vol_labels.get("paas.backup") == "true",
              archiver=ar, segments=len(pitr.segments(root)))

        r = pitr.restore(svc, pctl, ctx, NAME, pitr.iso(t_a), keep=True, who="e2e")
        insp = json.loads(sh("docker", "inspect", f"paas-svc-{NAME}-pitr").stdout)[0]
        mounts = {m["Destination"]: m["RW"] for m in insp["Mounts"]}
        live_rows = X("SELECT count(*) FROM orders", db="shop_production").strip()
        sh("docker", "rm", "-f", f"paas-svc-{NAME}-pitr")
        sh("docker", "volume", "rm", "-f", r["kept"]["volume"])
        check("past", r["databases"]["shop_production"]["rows"] == 100 and live_rows == "0" and
              insp["HostConfig"]["NetworkMode"] == "none" and mounts.get("/wal") is False and insp["HostConfig"]["ReadonlyRootfs"],
              recovered=r["databases"], replayed=r.get("replayed_until"), seconds=r["seconds_to_recover"], live_rows=live_rows)

        names = [n for n, _, _ in pitr.segments(root)]
        plain = Path(root, "archive", names[0][:24])         # one segment as 0.25 and earlier stored them
        whole = sh("docker", "exec", rec["container"], "sh", "-c", f"gzip -dc /wal/archive/{names[0]} > /wal/archive/{plain.name}"
                   f" && rm /wal/archive/{names[0]} && stat -c %s /wal/archive/{plain.name}")
        check("compressed", all(n.endswith(".gz") for n in names) and whole.stdout.strip() == "16777216" and
              sum(b for _, _, b in pitr.segments(root) if b < 16 << 20) < 8 << 20, segments=len(names), one=whole.stdout.strip())

        X('SET ROLE "shop_production"; CREATE SCHEMA cron; CREATE TABLE cron.job (jobid int, command text, active bool);'
          "INSERT INTO cron.job VALUES (1, 'SELECT send_mail()', true);", db="shop_production")
        time.sleep(1.5)
        t_q = dt.datetime.now(dt.timezone.utc)               # nothing is committed after this
        X("SELECT pg_logical_emit_message(false, 'e2e', 'no commit'); SELECT pg_switch_wal();")   # WAL, but no commit
        for _ in range(30):
            if pitr.spans(root)[-1]["to_epoch"] >= t_q.timestamp():
                break
            time.sleep(1)
        r = pitr.restore(svc, pctl, ctx, NAME, pitr.iso(t_q), database="shop_production", who="e2e")
        into = r["copy"]["into"]
        check("quiet", r["databases"]["shop_production"]["rows"] == 1 and "nothing was committed" in (r.get("note") or ""),
              note=r.get("note"), replayed=r["replayed_until"])
        jobs_on = [X("SELECT active FROM cron.job", db=d).strip() for d in ("shop_production", into)]
        check("schedules", jobs_on == ["t", "f"], live_and_copy=jobs_on)
        pitr.drop(svc, pctl, ctx, NAME, into, into)
        X("DROP SCHEMA cron CASCADE", db="shop_production")

        r = pitr.restore(svc, pctl, ctx, NAME, pitr.iso(t_b), database="shop_production", who="e2e")
        into = r["copy"]["into"]
        side = X("SELECT count(*), sum(total) FROM orders", db=into).strip()
        owner = X("SELECT tableowner FROM pg_tables WHERE tablename = 'orders'", db=into).strip()
        check("beside", side == "250\t31375" and owner == "shop_production" and
              X("SELECT count(*) FROM orders", db="shop_production").strip() == "0", into=into, rows=side)

        r = pitr.restore(svc, pctl, ctx, NAME, pitr.iso(t_b), database="shop_production", replace=True,
                         confirm="shop_production", who="e2e")
        kept = r["copy"]["kept_as"]
        now_rows = X("SELECT count(*) FROM orders", db="shop_production").strip()
        allow = X(f"SELECT datallowconn FROM pg_database WHERE datname = '{kept}'").strip()
        X(f'ALTER DATABASE "{kept}" WITH ALLOW_CONNECTIONS true;')               # to look inside it here
        old_rows = X("SELECT count(*) FROM orders", db=kept).strip()
        app = sh("docker", "exec", "-e", "PGPASSWORD=pw", rec["container"], "psql", "-h", "127.0.0.1", "-U", "shop_production",
                 "-d", "shop_production", "-Atc", "INSERT INTO orders (total) VALUES (1) RETURNING id")
        check("replace", now_rows == "250" and old_rows == "0" and allow == "f" and app.returncode == 0,
              kept=kept, app=(app.stdout + app.stderr).strip()[:120])

        pitr.drop(svc, pctl, ctx, NAME, kept, kept)            # the minute's name is free again for the next replace
        rows_before = X("SELECT count(*) FROM orders", db="shop_production").strip()
        real_pipe = svc._pipe

        def killed(*a, **k):                                 # the process dies while pg_restore loads the copy
            raise KeyboardInterrupt("killed")
        svc._pipe = killed
        try:
            pitr.restore(svc, pctl, ctx, NAME, pitr.iso(t_a), database="shop_production", replace=True,
                         confirm="shop_production", who="e2e")
        except KeyboardInterrupt:
            pass
        finally:
            svc._pipe = real_pipe
        cut = sh("docker", "exec", "-e", "PGPASSWORD=pw", rec["container"], "psql", "-h", "127.0.0.1", "-U",
                 "shop_production", "-d", "shop_production", "-Atc", "SELECT count(*) FROM orders")
        journal = pitr.journal_path(ctx, NAME).exists()
        sh("docker", "rm", "-f", f"paas-svc-{NAME}-pitr")    # the throw-away engine a killed process leaves behind
        res = pitr.resume(svc, pctl, ctx, NAME)
        after = sh("docker", "exec", "-e", "PGPASSWORD=pw", rec["container"], "psql", "-h", "127.0.0.1", "-U",
                   "shop_production", "-d", "shop_production", "-Atc", "SELECT count(*) FROM orders")
        left = X("SELECT datname FROM pg_database WHERE datname LIKE 'shop_production_before%'").strip()
        check("cut-off", journal and cut.returncode != 0 and res and res[0]["result"] == "undone" and
              after.stdout.strip() == rows_before and not left and not pitr.journal_path(ctx, NAME).exists(),
              while_cut=(cut.stdout + cut.stderr).strip()[-120:], resumed=res, rows=after.stdout.strip(), left=left)

        # 0.21 (R8-6): an unsettled journal (the catalog contradicts it: the kept original it names is not there) stops
        # every copy-back, and a new --replace never writes over it. 0.20 went on and replaced the live database.
        jp = pitr.journal_path(ctx, NAME)
        forged = {"service": NAME, "db": "shop_production", "old": "shop_production_before_20261212t1400",
                  "role": "shop_production", "phase": "restored", "ts": "2026-12-12T14:00:00Z"}
        jp.parent.mkdir(parents=True, exist_ok=True)
        jp.write_text(json.dumps(forged))
        held = None
        try:
            pitr.restore(svc, pctl, ctx, NAME, pitr.iso(t_a), database="shop_production", replace=True,
                         confirm="shop_production", who="e2e")
        except pitr.PitrError as e:
            held = str(e)
        still = sh("docker", "exec", "-e", "PGPASSWORD=pw", rec["container"], "psql", "-h", "127.0.0.1", "-U",
                   "shop_production", "-d", "shop_production", "-Atc", "SELECT count(*) FROM orders").stdout.strip()
        kept = json.loads(jp.read_text())
        check("unsettled-holds", bool(held) and "unsettled" in held and still == rows_before and
              kept.get("old") == forged["old"] and kept.get("unsettled"), held=(held or "")[:160], rows=still,
              journal_kept=kept.get("old") == forged["old"])
        pitr.resume(svc, pctl, ctx, NAME, discard=True)       # a person looked: retired, its record kept

        refusals = []
        for kw in ({"to": pitr.iso(dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1))},
                   {"to": "2020-01-01T00:00:00Z"}, {"to": "2026-12-11T20:15:00"},
                   {"to": pitr.iso(t_b), "database": "shop_production", "replace": True, "confirm": "nope"}):
            try:
                pitr.restore(svc, pctl, ctx, NAME, **kw)
                refusals.append(None)
            except pitr.PitrError as e:
                refusals.append(str(e)[:80])
        check("refusals", all(refusals), got=refusals)

        st = pitr.status(svc, pctl, ctx, NAME)
        check("status", st["on"] and st["window"]["from"] and st["window"]["to"] and st["window"]["bases"] == 1 and
              not st["findings"], window=st["window"], findings=st["findings"])

        before = len(pitr.segments(root))
        m = pitr.maintain(svc, pctl, ctx, NAME)
        check("prune", m.get("base") is None and m["bases_removed"] == [] and len(pitr.segments(root)) == before, maintain=m)

        up = sh("docker", "inspect", "-f", "{{.State.StartedAt}}", rec["container"]).stdout
        r = pitr.enable(svc, pctl, ctx, NAME, keep_days=3, who="e2e")
        check("keep-days", not r["restarted"] and r["base"].get("kept") and svc.load(ctx, NAME)["pitr"]["keep_days"] == 3 and
              up == sh("docker", "inspect", "-f", "{{.State.StartedAt}}", rec["container"]).stdout, got=r)

        segs = sorted(pitr.segments(root), key=lambda x: pitr.seg_number(x[0]))
        lost = segs[len(segs) // 2]
        after_loss = dt.datetime.fromtimestamp(segs[-1][1], dt.timezone.utc)
        Path(root, "archive", lost[0]).unlink()
        t0 = time.time()
        try:
            pitr.restore(svc, pctl, ctx, NAME, pitr.iso(after_loss), who="e2e")
            said = None
        except pitr.PitrError as e:
            said = str(e)
        took = time.time() - t0
        pitr.base_backup(svc, pctl, ctx, NAME)
        st = pitr.status(svc, pctl, ctx, NAME)
        check("hole", bool(said) and took < 60 and len(st["window"].get("spans") or []) == 2 and
              any("hole" in f["title"] for f in st["findings"]), said=said, seconds=round(took, 1), spans=st["window"].get("spans"))

        try:
            pitr.drop(svc, pctl, ctx, NAME, "shop_production", "shop_production")
            bound_refused = False
        except pitr.PitrError:
            bound_refused = True
        d = pitr.drop(svc, pctl, ctx, NAME, into, into)
        gone = X(f"SELECT count(*) FROM pg_database WHERE datname = '{into}'").strip()
        check("drop", bound_refused and d["dropped"] == into and gone == "0")
    finally:
        cleanup()
    bad = [r["check"] for r in RESULTS if not r["ok"]]
    print(json.dumps({"passed": len(RESULTS) - len(bad), "failed": bad}))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
