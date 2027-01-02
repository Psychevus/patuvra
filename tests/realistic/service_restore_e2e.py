#!/usr/bin/env python3
"""A managed service put back on a machine that has lost its data, against real PostgreSQL, Valkey and restic (DR-03).

    sudo python3 tests/realistic/service_restore_e2e.py [--image REF] [--valkey-image REF]

Up to 0.25 the platform backed its databases up every night and proved the dumps in a drill, but had no command that
put one back: after a lost host the operator had to rebuild the engine, its roles and access rules by hand from the
snapshots. Each engine is made by the platform's own functions, filled, backed up into a restic repository of this
test, destroyed with its volume, network and state, and put back by `pctl service restore`'s function:

  pg-refuses   a restore over an existing volume is refused
  pg-restored  after the loss: every row, role and grant, and the app's own login works
  pg-drill     the restored service passes the platform's own drill
  pg-earlier   an earlier backup, chosen by its time, brings back that night's rows
  pg-cut-off   a restore killed while it loads leaves a note: the service does not start on half of its data, and the
               same command run again finishes
  pg-killed    one that is to replace what the service holds, killed while it loads: one pass of the watchdog puts back every
               row the service held, starts it and says so
  pg-killed-late  the same killed once the backup's data was whole: the watchdog does the rest of the restore
  pg-hung-up   the terminal goes away in the middle of it (SIGHUP, as from a broken SSH connection): it goes on to its end
  pg-kept      a service deleted without --purge comes back on the volume it kept
  pg-purged    one deleted with --purge comes back from the backup that the purge had asked for, and its apps' logins work
  pg-differs   a dump that is not what the backup recorded is refused and removed; --accept-differences keeps it and
               the record says so
  pitr-asks    a service with point-in-time recovery whose volume is lost while the archive holds more than the last
               backup: a plain restore names both ways (--to latest, --from latest) and does nothing
  pitr-to-latest  --to latest replays to the end of the archive: the 17 rows written after the last backup are back, the
               old archive is set aside and the restored engine gets a base backup of its own
  pitr-replace-damaged  a running engine whose files are damaged while an app is bound to it: --replace recovers to the
               last write (including the second not yet archived) and keeps the damaged volume aside
  pitr-former-archive  --to a moment on the previous engine's line reads the archive a restore had set aside
  pitr-kept    --kept puts back what the last --replace restore set aside
  vk-restored  Valkey: every key and the ACL users are back, and they survive a restart (the append-only file)
One line of JSON per check; exit 1 on any failure.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import pty
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import formerdata  # noqa: E402
import pctl  # noqa: E402
import pitr  # noqa: E402
import services as svc  # noqa: E402
import svcrestore  # noqa: E402
import svcrevive  # noqa: E402

PG, VK, PI = "restpg", "restvk", "restpitr"
RESULTS: list[dict] = []
ETC: Path | None = None
_real_run = pctl.run


def run(args, **kw):        # json-file instead of journald (none in a container), and this test's own /etc/paas
    a = list(args)
    if a[:2] == ["docker", "run"] and "--log-driver" in a:
        i = a.index("--log-driver")
        a[i + 1] = "json-file"
        if "--log-opt" in a:
            j = a.index("--log-opt")
            del a[j:j + 2]
    if a[:1] == ["restic"]:
        a = [str(ETC) if x == "/etc/paas" else x for x in a]
    if a[:2] == ["docker", "pull"]:
        return subprocess.CompletedProcess(a, 0, "", "")        # pulled below, through a mirror
    return _real_run(a, **kw)


pctl.run = run


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1], default=str), flush=True)


def sh(*a, **k):
    return subprocess.run(list(a), capture_output=True, text=True, **k)


THEIRS = Path("/etc/paas/platform.toml")


@contextlib.contextmanager
def alone(*names: str):
    """A platform that is installed on this machine takes away the copies of drills that nobody works at, every few minutes.
    This test's own notes and locks are in its own directories, so it holds that platform's lock for its services as well."""
    with contextlib.ExitStack() as held:
        if Path("/run/paas").is_dir() and THEIRS.is_file():
            theirs = pctl.Ctx(THEIRS)                 # a lock made with any other context would be closed to its Bridge
            for n in names:
                held.enter_context(pctl.locked(theirs, f"service-{n}"))
        yield


def gone(name: str) -> None:
    """The service's containers, volumes and network, as after a lost host (its record and backups are files)."""
    for c in sh("docker", "ps", "-aq", "--filter", f"label=paas.service-name={name}").stdout.split():
        sh("docker", "rm", "-f", c)
    for v in sh("docker", "volume", "ls", "-q", "--filter", f"label=paas.service-name={name}").stdout.split():
        sh("docker", "volume", "rm", "-f", v)
    sh("docker", "network", "rm", f"paas-svc-{name}")


def pin(kind: str, ref: str) -> None:
    if sh("docker", "image", "inspect", ref).returncode:
        sh("docker", "pull", ref, check=True)
    names = json.loads(sh("docker", "image", "inspect", ref, "--format", "{{json .RepoDigests}}", check=True).stdout)
    digest = next(n for n in names if n.startswith(re.split("[:@]", ref)[0] + "@"))       # not the name that an import gave it in the server's own registry
    svc.CATALOG[kind]["image"] = f"{ref.split('@')[0]}@{digest.split('@')[1]}"
    svc.IMAGE_REPOS[kind] = digest.split("@")[0]


def context(tmp: Path) -> pctl.Ctx:
    global ETC
    ETC = tmp / "etc"
    (ETC / "keys").mkdir(parents=True)
    subprocess.run(["age-keygen", "-o", str(ETC / "keys/host.agekey")], check=True, capture_output=True)
    pub = subprocess.run(["age-keygen", "-y", str(ETC / "keys/host.agekey")], check=True, capture_output=True, text=True).stdout
    (ETC / "keys/host.recipient").write_text(pub)
    (ETC / "keys/restic.pass").write_text("service-restore-e2e\n")
    (ETC / "backup.env").write_text(f"RESTIC_REPOSITORY={tmp}/restic\nRESTIC_PASSWORD_FILE={ETC}/keys/restic.pass\n")
    conf = ETC / "platform.toml"
    conf.write_text(f'[platform]\nstate_dir = "{tmp}/state"\nrun_dir = "{tmp}/run"\nrepo_dir = "{tmp}/repo"\nledger_dir = "{tmp}/ledger"\n'
                    f'domain = "example.test"\nmemory_budget = "4g"\nage_identity = "{ETC}/keys/host.agekey"\nbackup_env = "{ETC}/backup.env"\n')
    ctx = pctl.Ctx(conf)
    ctx.state.mkdir(parents=True)
    return ctx


def refused(fn, *a, **k) -> str:
    try:
        fn(*a, **k)
    except svc.ServiceError as e:
        return str(e)
    return ""


def restore(ctx, name, **k):
    return svcrestore.restore(svc, pctl, ctx, name, **k)


def postgres(ctx) -> None:
    X = lambda sql, db="postgres": svc._exec(pctl, svc.load(ctx, PG), f'SET search_path = "$user", public; {sql}', db=db).strip()  # noqa: E731
    count = lambda: int(X("SELECT count(*) FROM orders", "shop_production"))  # noqa: E731
    svc.create(pctl, ctx, "postgres", PG, memory="256m")
    for app in ("shop", "blog"):
        svc.ensure_binding(pctl, ctx, {"service": PG, "kind": "postgres", "database": f"{app}_production", "role": f"{app}_production"})
    X('SET ROLE "shop_production"; CREATE TABLE orders (id serial PRIMARY KEY, total int);'
      "INSERT INTO orders (total) SELECT g FROM generate_series(1, 20000) g;", "shop_production")
    X('SET ROLE "blog_production"; CREATE TABLE posts (id serial PRIMARY KEY, t text);'
      "INSERT INTO posts (t) SELECT md5(g::text) FROM generate_series(1, 5000) g;", "blog_production")
    pctl.backup_run(ctx)
    first = svc.last_backup_manifest(ctx, PG)["ts"]
    X("INSERT INTO orders (total) VALUES (99)", "shop_production")
    time.sleep(1.1)
    snap = pctl.backup_run(ctx)["snapshot"]
    check("pg-refuses", "never writes over data" in (why := refused(restore, ctx, PG)), said=why[:160])

    gone(PG)
    shutil.rmtree(ctx.state)
    pctl.run(["restic", "restore", snap, "--include", str(ctx.state), "--target", "/"], env=pctl.backup_env(ctx))
    r = restore(ctx, PG)
    logins = [(c.get("app") or {}).get("ok") for c in r["checks"] if c.get("database")]
    check("pg-restored", r["ok"] and count() == 20001 and logins == [True, True], seconds=r["seconds"], logins=logins, next=r["next"])
    d = svc.drill(pctl, ctx, PG)
    check("pg-drill", d["ok"], seconds=d.get("seconds"))

    gone(PG)
    r = restore(ctx, PG, frm=first)
    check("pg-earlier", r["ok"] and count() == 20000, backup=first, rows=count())

    gone(PG)
    pid = os.fork()
    if pid == 0:                                        # the process dies in the middle of the load
        svc.load_pg = lambda *a, **k: os.kill(os.getpid(), 9)
        restore(ctx, PG)
        os._exit(1)
    os.waitpid(pid, 0)
    note, why = svcrestore.unfinished(ctx, PG), refused(svc.start, pctl, ctx, PG)
    r = restore(ctx, PG)
    check("pg-cut-off", bool(note) and "cut off" in why and r["ok"] and count() == 20001 and not svcrestore.unfinished(ctx, PG),
          said=why[:160])

    cut_off_over_data(ctx, X, count)

    svc.delete(pctl, ctx, PG, PG)
    r = restore(ctx, PG, kept=True)
    check("pg-kept", r["ok"] and count() == 20001, volume=r["volume"])

    made = svc.backup(pctl, ctx, PG)
    rec = svc.delete(pctl, ctx, PG, PG, purge=True)
    none = sh("docker", "volume", "inspect", f"paas-svc-{PG}-data").returncode != 0
    r = restore(ctx, PG)
    logins = [(c.get("app") or {}).get("ok") for c in r["checks"] if c.get("database")]
    check("pg-purged", made["ok"] and none and r["ok"] and count() == 20001 and logins == [True, True] and not Path(rec["record"]).exists(),
          seconds=r["seconds"], logins=logins)

    gone(PG)
    f = svc.state_dir(ctx) / PG / "backups.jsonl"
    *before, last = f.read_text().splitlines()
    man = json.loads(last)
    data = next(i for i in man["items"] if i["database"] == "shop_production")["fingerprint"]["data"]
    data.update({t: "1:other" for t in data})
    f.write_text("\n".join([*before, json.dumps(man)]) + "\n")
    why = refused(restore, ctx, PG)
    left = sh("docker", "volume", "inspect", f"paas-svc-{PG}-data").returncode == 0
    r = restore(ctx, PG, accept_differences=True)
    rec = svc.load(ctx, PG)["restored"]
    check("pg-differs", "not what the backup recorded" in why and not left and not r["ok"] and bool(rec.get("differences")),
          said=why[:200], recorded=rec)
    gone(PG)


def cut_off_over_data(ctx, X, count) -> None:
    """R14-219: the service holds one row more than the backup, and the restore that is to replace it does not come to its end by itself."""
    over = {"replace": True, "confirm": PG}
    X("INSERT INTO orders (total) VALUES (100)", "shop_production")
    for name, at, want, said in (("pg-killed", "load_pg", 20002, "holds what it held before"), ("pg-killed-late", "start", 20001, "the rest is done")):
        pid = os.fork()
        if pid == 0:
            setattr(svc, at, lambda *a, **k: os.kill(os.getpid(), 9))
            restore(ctx, PG, **over)
            os._exit(1)
        os.waitpid(pid, 0)
        down = svcrevive.gone(svcrevive.look(pctl), [svc.container(PG)]) == [svc.container(PG)]
        did = svcrevive.restores(pctl, ctx)
        check(name, down and len(did) == 1 and said in did[0] and count() == want and svcrestore.unfinished(ctx, PG) is None, did=did, rows=count())
    X("INSERT INTO orders (total) VALUES (100)", "shop_production")
    pid, terminal = pty.fork()
    if pid == 0:
        with pctl.locked(ctx, f"service-{PG}"):
            restore(ctx, PG, **over)
        os._exit(7)
    end = time.time() + 60
    while time.time() < end and not (svcrestore.unfinished(ctx, PG) or {}).get("set_aside"):
        time.sleep(0.01)
    os.close(terminal)
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    kept = [v for k in formerdata.kept(pctl, PG) for v in k["volumes"].values()]
    check("pg-hung-up", code == 7 and count() == 20001 and svcrestore.unfinished(ctx, PG) is None and len(kept) == 2, code=code, rows=count(), kept=kept)
    sh("docker", "volume", "rm", *kept)                   # what they had put aside: no purge while it is there


def rows(ctx) -> str:
    return svc._exec(pctl, svc.load(ctx, PI), "SELECT count(*) FROM public.o", db="shop_production").strip()


def recovery_window(ctx) -> None:
    X = lambda sql, db="postgres": svc._exec(pctl, svc.load(ctx, PI), f'SET search_path = "$user", public; {sql}', db=db).strip()  # noqa: E731

    def archived(upto: int) -> None:                     # make the engine archive what it holds now, not in a minute
        X(f'SET ROLE "shop_production"; INSERT INTO o (t) SELECT g FROM generate_series({upto - 16}, {upto}) g;', "shop_production")
        svc._exec(pctl, svc.load(ctx, PI), "SELECT pg_switch_wal();")
        time.sleep(2)
    svc.create(pctl, ctx, "postgres", PI, memory="256m")
    svc.ensure_binding(pctl, ctx, {"service": PI, "kind": "postgres", "database": "shop_production", "role": "shop_production"})
    X('SET ROLE "shop_production"; CREATE TABLE o (id serial PRIMARY KEY, t int); INSERT INTO o (t) SELECT g FROM generate_series(1, 1000) g;',
      "shop_production")
    pitr.enable(svc, pctl, ctx, PI)
    svc.backup(pctl, ctx, PI)
    archived(1017)                                        # 17 rows written after the last backup: only the archive has them
    sh("docker", "rm", "-f", svc.container(PI))           # the data is lost, the archive volume is not
    sh("docker", "volume", "rm", f"paas-svc-{PI}-data")
    sh("docker", "network", "rm", f"paas-svc-{PI}")

    asked = ""                                            # the volume is gone and the archive is ahead of the backup: it names both ways
    try:
        restore(ctx, PI)
    except svc.ServiceError as e:
        asked = str(e)
    check("pitr-asks", "--to latest" in asked and "--from latest" in asked and "one of two ways" in asked, said=asked[:220])

    r = restore(ctx, PI, to="latest")                     # to the end of the archive: all 17 rows that no backup held
    check("pitr-to-latest", r["ok"] and r["archive"]["old_kept_as"].startswith("before-restore-") and bool(r["archive"].get("base"))
          and rows(ctx) == "1017", archive=r.get("archive"), rows=rows(ctx), replayed=r.get("replayed_until"))

    before = pctl.iso()                                   # a moment on this engine's own line, before the next write
    time.sleep(1.2)
    X('SET ROLE "shop_production"; INSERT INTO o (t) VALUES (1018);', "shop_production")   # one more: 1018 rows
    svc._exec(pctl, svc.load(ctx, PI), "SELECT pg_switch_wal();")
    time.sleep(2)
    cont = svc.container(PI)                              # its files are damaged while the app is bound to it
    sh("docker", "exec", cont, "sh", "-c", "head -c 8192 /dev/zero > /var/lib/postgresql/data/global/pg_control")
    sh("docker", "kill", cont)
    r2 = restore(ctx, PI, to="latest", replace=True, confirm=PI)
    check("pitr-replace-damaged", r2["ok"] and (r2.get("kept") or []) and rows(ctx) == "1018",
          kept=r2.get("kept"), rows=rows(ctx), to=r2.get("to"))

    r3 = restore(ctx, PI, to=before, replace=True, confirm=PI)   # a moment in the archive a restore set aside
    check("pitr-former-archive", r3["ok"] and rows(ctx) == "1017", rows=rows(ctx), to=before)

    r4 = restore(ctx, PI, kept=True, confirm=PI)          # back to what the last restore set aside (the 1018-row state)
    check("pitr-kept", r4["ok"] and rows(ctx) == "1018", rows=rows(ctx))
    gone(PI)


def valkey(ctx) -> None:
    ask = lambda *a: svc._vk(pctl, ctx, svc.load(ctx, VK), *a).strip()  # noqa: E731
    svc.create(pctl, ctx, "valkey", VK, memory="64m")
    svc.ensure_binding(pctl, ctx, {"service": VK, "kind": "valkey", "database": "0", "role": "shop_production"})
    ask("EVAL", "for i=1,3000 do server.call('SET','k'..i,string.rep('x',100)..i) end return 1", "0")
    ask("HSET", "h", "a", "1")
    svc.backup(pctl, ctx, VK)
    gone(VK)
    r = restore(ctx, VK)
    users = ask("ACL", "USERS").split()
    sh("docker", "restart", svc.container(VK))
    end = time.time() + 30
    while time.time() < end and sh("docker", "inspect", "-f", "{{.State.Health.Status}}", svc.container(VK)).stdout.strip() != "healthy":
        time.sleep(0.5)
    check("vk-restored", r["ok"] and ask("DBSIZE") == "3001" and ask("HGET", "h", "a") == "1" and "shop_production" in users,
          seconds=r["seconds"], users=users, keys_after_restart=ask("DBSIZE"))
    gone(VK)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--image", default="mirror.gcr.io/library/postgres:17-alpine")
    ap.add_argument("--valkey-image", default="mirror.gcr.io/valkey/valkey:8-alpine")
    a = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("run as root (Docker volumes, restic)")
    pin("postgres", a.image)
    pin("valkey", a.valkey_image)
    with tempfile.TemporaryDirectory(prefix="paas-restore-e2e-") as t, alone(PG, PI, VK):
        ctx = context(Path(t))
        try:
            for n in (PG, PI, VK):
                gone(n)
            postgres(ctx)
            recovery_window(ctx)
            valkey(ctx)
        finally:
            for n in (PG, PI, VK):
                gone(n)
    bad = [r["check"] for r in RESULTS if not r["ok"]]
    print(json.dumps({"passed": len(RESULTS) - len(bad), "failed": bad}))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
