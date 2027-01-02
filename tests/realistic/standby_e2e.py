#!/usr/bin/env python3
"""Warm standby between two Docker daemons and a real SSH hop (docs/standby.md).

    sudo python3 tests/realistic/standby_e2e.py --standby-docker unix:///tmp/d2/docker.sock [--image REF]

The primary is this host's Docker daemon; the standby is a second daemon (its own data root, `--bridge none`), so
nothing is shared but what the platform ships. Shipping goes over SSH to a throw-away sshd on 127.0.0.1:47333 whose
only entry for the shipping key is the forced write-only rsync `pctl standby accept` writes. Needs rsync (with rrsync),
openssh-server and the postgres image in both daemons (and, when this host runs the platform's registry, whose volume
is then shipped, its image through mirror.gcr.io in the standby's daemon). One line of JSON per check, exit 1 on any
failure:

  pair        a key of its own, the standby's host key pinned, the accept line forced to `rrsync -wo` from one address
  ship        WAL, base backups, a backup-labelled volume, configuration and state arrive; a heartbeat too
  write-only  the shipping key cannot read anything back from the standby, nor run a command
  warm        the standby builds a recovering engine from the newest base (no network, archive read-only) and it
              serves read-only queries with the primary's rows
  follow      rows written on the primary after that reach the standby with the next ship and replay
  refuse      promote refuses while the primary's heartbeat is fresh, and without the typed PROMOTE
  tail        (0.24) the last shipment arrived after the warm timer's last run: its WAL is in incoming only
  promote     with --force: the engine is promoted, configuration, state and the volume are in place (its symlink
              as the primary had it, and its files writable by the app's uid in this daemon's remapped range, also
              when that range differs: --standby-remap-base, R11-35), and the service starts on the standby from
              the shipped record with every row,
              the last shipment's too (R11-28: 0.23 promoted without it), writable; a shipped registry volume gets
              its registry container (R11-29: 0.23 took the volume for the container and stopped there)
  unproven    (0.28) a fence command that ends with 0 and has no check: refused before anything is asked or moved, and the
              engine goes on following; with --force and a reason it goes on, and the record says who, when, why
  stores      (0.28) the answer names each store with its source and the time its last copy is of, and what was found in it
  backups     (0.28) the record of the backups that came along is the primary's, by name, and none is this server's
  fence       (0.19) promote revoked the primary's shipping key first: the primary's next ship is refused by sshd and
              its Doctor says, as critical, that the standby may have taken over
"""
from __future__ import annotations

import argparse
import json
import os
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
import fencing  # noqa: E402
import standby as sb  # noqa: E402
import standalone  # noqa: E402

REGISTRY_MIRROR = "mirror.gcr.io/library/registry"

RESULTS: list[dict] = []
NAME, PORT = "sbe2e", 47333
VOL = "paas.shop.production.media"


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1], default=str), flush=True)


_real_run = pctl.run


def run(args, **kw):            # json-file instead of journald (no journald in this container)
    a = list(args)
    if a[:2] == ["docker", "run"] and "--log-driver" in a:
        i = a.index("--log-driver")
        a[i + 1] = "json-file"
        if "--log-opt" in a:
            j = a.index("--log-opt")
            del a[j:j + 2]
    if a[:2] == ["docker", "run"] and standalone.REGISTRY_IMAGE in a and os.environ.get("DOCKER_HOST"):
        # the standby's registry (promote's registry step): the same image by digest through the mirror this test
        # pulls from, and no port: both daemons live on one host, and the primary's registry holds 127.0.0.1:5000
        a[a.index(standalone.REGISTRY_IMAGE)] = REGISTRY_MIRROR + "@" + standalone.REGISTRY_IMAGE.split("@", 1)[1]
        if "-p" in a:
            j = a.index("-p")
            del a[j:j + 2]
    return _real_run(a, **kw)


pctl.run = run


def sh(*a, **k):
    return subprocess.run(list(a), capture_output=True, text=True, **k)


class Side:
    """Run the platform's code against one of the two Docker daemons."""
    def __init__(self, host: str | None):
        self.host = host

    def __enter__(self):
        self.old = os.environ.get("DOCKER_HOST")
        if self.host:
            os.environ["DOCKER_HOST"] = self.host
        else:
            os.environ.pop("DOCKER_HOST", None)

    def __exit__(self, *a):
        if self.old is None:
            os.environ.pop("DOCKER_HOST", None)
        else:
            os.environ["DOCKER_HOST"] = self.old


def cleanup(standby_host: str):
    for host in (None, standby_host):
        with Side(host):
            for c in (svc.container(NAME), f"paas-svc-{NAME}-pitr", sb.warm_name(NAME)):
                sh("docker", "rm", "-f", c)
            for v in sh("docker", "volume", "ls", "-q", "--filter", f"label=paas.service-name={NAME}").stdout.split() + [VOL]:
                sh("docker", "volume", "rm", "-f", v)
            sh("docker", "network", "rm", f"paas-svc-{NAME}")


def ctx_for(tmp: Path, name: str):
    d = tmp / name
    (d / "etc" / "keys").mkdir(parents=True)
    conf = d / "platform.toml"
    conf.write_text(f'[platform]\nstate_dir = "{d}/state"\nrun_dir = "{d}/run"\nrepo_dir = "{d}/repo"\n'
                    f'domain = "example.test"\nmemory_budget = "4g"\nage_identity = "{d}/etc/keys/host.agekey"\n')
    c = pctl.Ctx(conf)
    c.events = []
    c.event = lambda kind, **kv: c.events.append((kind, kv))
    return c


def sshd(tmp: Path) -> subprocess.Popen:
    d = tmp / "sshd"
    d.mkdir()
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(d / "host"), check=True)
    (d / "authorized_keys").write_text("")
    cfg = d / "sshd_config"
    cfg.write_text(f"Port {PORT}\nListenAddress 127.0.0.1\nHostKey {d}/host\nAuthorizedKeysFile {d}/authorized_keys\n"
                   f"PermitRootLogin prohibit-password\nPasswordAuthentication no\nStrictModes no\nPidFile {d}/pid\n"
                   "UsePAM no\n")
    Path("/run/sshd").mkdir(exist_ok=True)
    pr = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", str(cfg)], stderr=subprocess.DEVNULL)
    time.sleep(1)
    return pr


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--standby-docker", default="unix:///tmp/d2/docker.sock")
    ap.add_argument("--image", default="mirror.gcr.io/library/postgres:17-alpine")
    ap.add_argument("--busybox", default="mirror.gcr.io/library/busybox:1.37")
    ap.add_argument("--standby-remap-base", type=int, default=None,
                    help="where the standby daemon's remapped ids start, when its userns-remap user is another "
                         "than this host's (both servers read one /etc/docker/daemon.json here): R11-35")
    a = ap.parse_args()
    S = a.standby_docker
    os.umask(0o077)                 # as on an installed server; with a wider one the standby became warm here and nowhere else
    tmp = Path(tempfile.mkdtemp(prefix="paas-standby-e2e-"))
    prim, stby = ctx_for(tmp, "primary"), ctx_for(tmp, "standby")
    if a.standby_remap_base is not None:
        ours = pctl.Ctx.remap_base                          # also of the settings promote reads anew
        pctl.Ctx.remap_base = lambda c: ours(c) if c is prim else a.standby_remap_base
    incoming = tmp / "incoming"
    cleanup(S)
    daemon = sshd(tmp)
    try:
        # ---------------------------------------------------------------- the primary: a service with PITR, a volume
        cat = svc.CATALOG["postgres"]
        # a pinned record is required (0.20, R7-3); this test pulls through a mirror, so the record names the mirror's
        # repository: a fixture choice, the production rule (docker.io only) is unit-tested in test_broker_planted
        if sh("docker", "image", "inspect", a.image).returncode:
            sh("docker", "pull", "-q", a.image, check=True)
        names = json.loads(sh("docker", "image", "inspect", a.image, "--format", "{{json .RepoDigests}}", check=True).stdout)
        digest = next(n for n in names if n.startswith(re.split("[:@]", a.image)[0] + "@"))       # not the name that an import gave it in the server's own registry
        svc.IMAGE_REPOS["postgres"] = digest.split("@")[0]
        a.image = f"{a.image}@{digest.split('@')[1]}" if "@" not in a.image else a.image
        rec = {"name": NAME, "kind": "postgres", "image": a.image, "version": cat["version"], "major": cat["major"],
               "memory": "256m", "cpus": 1.0, "network": f"paas-svc-{NAME}", "subnet": "172.30.202.0/24", "ip": "172.30.202.10",
               "volume": f"paas-svc-{NAME}-data", "container": svc.container(NAME), "protected": True, "created": pctl.iso(),
               "by": "e2e", "databases": {}, "mode": "store"}
        labels = ["--label", "paas.platform=true", "--label", "paas.stateful=postgres", "--label", f"paas.service-name={NAME}"]
        sh("docker", "network", "create", "--internal", "--subnet", rec["subnet"], *labels, rec["network"], check=True)
        sh("docker", "volume", "create", *labels, rec["volume"], check=True)
        sh("docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "-v", f"{rec['volume']}:/d",
           "--entrypoint", "chown", a.image, "70:70", "/d", check=True)
        init = ("set -e; initdb -D /var/lib/postgresql/data -U postgres --auth-local=trust --auth-host=scram-sha-256 "
                "--pwfile=/dev/stdin -E UTF8 --no-locale --data-checksums >/dev/null; "
                "printf '%s' \"$HBA\" > /var/lib/postgresql/data/pg_hba.conf")
        sh("docker", "run", "--rm", "-i", "--network", "none", "--user", "70:70", "--cap-drop", "ALL", "-e", f"HBA={svc.PG_HBA}",
           "-v", f"{rec['volume']}:{cat['data']}", "--entrypoint", "sh", a.image, "-c", init, input="adminpw\n", check=True)
        svc.save(pctl, prim, rec)
        svc.start(pctl, prim, NAME)
        X = lambda sql, db="postgres", c=None: svc._exec(pctl, {"container": c or rec["container"], "kind": "postgres"}, f'SET search_path = "$user", public; {sql}', db=db)  # noqa: E731
        X('CREATE ROLE "shop_production" LOGIN; CREATE DATABASE "shop_production" OWNER "shop_production";')
        cur = svc.load(prim, NAME)
        cur["databases"]["shop_production"] = {"role": "shop_production", "created": pctl.iso(), "checks": []}
        svc.save(pctl, prim, cur)
        pitr.enable(svc, pctl, prim, NAME, who="e2e")
        X('SET ROLE "shop_production"; CREATE TABLE orders (id serial PRIMARY KEY, total int);'
          'INSERT INTO orders (total) SELECT g FROM generate_series(1, 300) g;', db="shop_production")
        X("SELECT pg_switch_wal();")
        pctl.ensure_volume(VOL, {"paas.app": "shop", "paas.env": "production", "paas.backup": "true"})
        sh("docker", "run", "--rm", "--network", "none", "-v", f"{VOL}:/v", a.busybox, "sh", "-c",
           "mkdir -p /v/img && echo logo > /v/img/logo.svg && chown -R 10001:10001 /v/img && ln -s img/logo.svg /v/current",
           check=True)
        (Path(prim.p["age_identity"]).parent.parent / "platform-marker").write_text("from the primary\n")

        # ---------------------------------------------------------------- pair and accept
        r = sb.pair(pctl, prim, "127.0.0.1", PORT)
        acc = sb.accept(pctl, r["public_key"], "127.0.0.1", incoming=incoming, authorized=tmp / "sshd" / "authorized_keys")
        line = (tmp / "sshd" / "authorized_keys").read_text()
        check("pair", r["public_key"].startswith("ssh-ed25519 ") and 'from="127.0.0.1"' in line and "-wo " + str(incoming) in line
              and line.startswith("restrict,") and (sb.key_dir(prim) / "known_hosts").read_text().count("\n") == 1,
              fingerprint=r["host_key_fingerprint"], accept=acc["incoming"])

        # ---------------------------------------------------------------- ship
        for _ in range(20):
            if json.loads(X(pitr.ARCHIVER_SQL).strip())["archived"] >= 2:
                break
            time.sleep(1)
        s1 = sb.ship(pctl, prim, force=True)
        t_ship = time.time()
        got = sorted(str(p.relative_to(incoming)) for p in incoming.glob("*/*") if p.is_dir()) + sorted(
            str(p.relative_to(incoming)) for p in incoming.glob("*") if p.is_dir())
        check("ship", not s1["failed"] and s1["heartbeat"] and (incoming / "wal" / NAME / "base").is_dir() and
              (incoming / "volumes" / VOL / "img" / "logo.svg").is_file() and (incoming / "etc" / "platform-marker").is_file()
              and (incoming / "state" / "services" / NAME / "service.json").is_file()
              and not (incoming / "etc" / "keys" / "standby").exists(),
              shipped=s1["shipped"], failed=s1["failed"], dirs=got[:12])

        ssh = sb.ssh_command(prim, sb.load_conf(prim))
        pull = sh("rsync", "-a", "-e", " ".join(ssh), "root@127.0.0.1:etc/", str(tmp / "pulled") + "/")
        cmd = sh(*ssh, "root@127.0.0.1", "id")
        check("write-only", pull.returncode != 0 and not (tmp / "pulled" / "platform-marker").exists() and
              "uid=" not in cmd.stdout, pull=(pull.stderr or "").strip()[-120:], command=(cmd.stdout + cmd.stderr).strip()[-120:])

        # ---------------------------------------------------------------- the standby keeps warm
        with Side(S):
            w = sb.warm(svc, pctl, stby, incoming=incoming)
            rows = None
            for _ in range(60):
                try:
                    rows = X("SELECT count(*) FROM orders", db="shop_production", c=sb.warm_name(NAME)).strip()
                    if rows == "300":
                        break
                except pctl.PctlError:
                    pass
                time.sleep(1)
            insp = json.loads(sh("docker", "inspect", sb.warm_name(NAME)).stdout)[0]
            mounts = {m["Destination"]: m["RW"] for m in insp["Mounts"]}
            ro = sh("docker", "exec", sb.warm_name(NAME), "psql", "-U", "postgres", "-d", "shop_production", "-c",
                    "INSERT INTO orders (total) VALUES (1)")
        check("warm", rows == "300" and insp["HostConfig"]["NetworkMode"] == "none" and mounts.get("/archive") is False
              and "read-only transaction" in ro.stderr, state=w.get(NAME), rows=rows)

        X('SET ROLE "shop_production"; INSERT INTO orders (total) SELECT g FROM generate_series(301, 420) g;', db="shop_production")
        X("SELECT pg_switch_wal();")
        for _ in range(20):
            if json.loads(X(pitr.ARCHIVER_SQL).strip())["failed"] == 0 and len(pitr.segments(pitr._mount(pctl, rec))) >= 3:
                break
            time.sleep(1)
        time.sleep(max(0, 62 - (time.time() - t_ship)))     # the timer a minute later: WAL is due, the bulk waits
        s2 = sb.ship(pctl, prim)
        with Side(S):
            sb.warm(svc, pctl, stby, incoming=incoming)
            for _ in range(60):
                rows = X("SELECT count(*) FROM orders", db="shop_production", c=sb.warm_name(NAME)).strip()
                if rows == "420":
                    break
                time.sleep(1)
            st = sb.standby_status(svc, pctl, stby, incoming=incoming)
        check("follow", rows == "420" and st["services"][NAME]["in_recovery"] and st["heartbeat"]["age"] < 60 and
              s2["shipped"] == [f"wal/{NAME}"], rows=rows, shipped=s2["shipped"], status=st["services"], heartbeat=st["heartbeat"])

        # ---------------------------------------------------------------- promote
        with Side(S):
            refusals = []
            for kw in ({"confirm": "PROMOTE"}, {"confirm": "yes", "force": True}):
                try:
                    sb.promote(svc, pctl, stby, incoming=incoming, etc=tmp / "standby-etc", start=False, **kw)
                    refusals.append(None)
                except sb.StandbyError as e:
                    refusals.append(str(e)[:90])
        check("refuse", all(refusals), got=refusals)

        before = json.loads(X(pitr.ARCHIVER_SQL).strip())["archived"]
        X('SET ROLE "shop_production"; INSERT INTO orders (total) VALUES (999);', db="shop_production")
        X("SELECT pg_switch_wal();")
        for _ in range(30):
            if json.loads(X(pitr.ARCHIVER_SQL).strip())["archived"] > before:
                break
            time.sleep(1)
        pctl.write_atomic(prim.state / "backup/status.json", json.dumps({"run": {"ts": "2026-12-30T02:00:00Z", "ok": True}}))
        sb.ship(pctl, prim, force=True)
        sh("docker", "stop", "-t", "30", rec["container"])  # the primary goes down
        with Side(S):
            # 0.24 (R11-28): promote --force within the minute after that shipment, before the warm timer copied the
            # new WAL into the engine's archive: the segment holding row 999 is here, in incoming, and only there
            amp = json.loads(sh("docker", "volume", "inspect", f"paas-standby-{NAME}-archive").stdout)[0]["Mountpoint"]
            arrived = {e.name for e in os.scandir(incoming / "wal" / NAME / pitr.ARCHIVE_DIR) if not e.name.startswith(".")}
            tail = sorted(arrived - set(os.listdir(amp)))
            check("tail", bool(tail), only_in_incoming=tail)
            (tmp / "standby-etc").mkdir()
            (tmp / "off.sh").write_text(f"#!/bin/sh\ntouch {tmp}/asked\n")
            (tmp / "off.sh").chmod(0o755)
            (tmp / "standby-etc/standby-fence.json").write_text(json.dumps({"command": [str(tmp / "off.sh")], "check": None}))
            ways = {"incoming": incoming, "etc": tmp / "standby-etc", "start": False, "probe": lambda h, path: None,
                    "authorized": tmp / "sshd" / "authorized_keys"}
            try:
                sb.promote(svc, pctl, stby, "PROMOTE", **ways)
                refused = None
            except sb.StandbyError as e:
                refused = str(e)
            follows = (sb.replay(svc, pctl, NAME)["in_recovery"], sb.waiting(incoming), (tmp / "asked").exists())
            real_copy, cut = sb._copy_tree, []

            def copy_cut_once(p_, src, dst):                # the promotion is cut off half way (R7-7)
                if src.endswith("/state") and not cut:
                    cut.append(src)
                    raise pctl.PctlError("rsync: connection unexpectedly closed (injected)")
                return real_copy(p_, src, dst)
            sb._copy_tree = copy_cut_once
            # 0.21 (R8-7): the recovering engine vanishes after the promotion began and before it confirmed anything
            # (out of memory, a person, a crash). 0.20 said "start it with pctl standby warm", which refuses once a
            # promotion exists; promote now starts the one engine itself (after checking nothing else mounts the data
            # volume) and confirms it left recovery.
            real_revoke = sb.revoke_primary

            def revoke_then_lose_engine(p_, authorized):
                out = real_revoke(p_, authorized)
                sh("docker", "rm", "-f", sb.warm_name(NAME))
                return out
            sb.revoke_primary = revoke_then_lose_engine
            try:
                first = None
                try:
                    sb.promote(svc, pctl, stby, "PROMOTE", force=True, reason="its container was stopped by hand", who="e2e", **ways)
                except sb.StandbyError as e:
                    first = str(e)
                rewarm = sb.warm(svc, pctl, stby, incoming=incoming)
                engine = sh("docker", "ps", "-aq", "-f", f"name=^{sb.warm_name(NAME)}$").stdout.strip()
                pr = sb.promote(svc, pctl, stby, "PROMOTE", incoming=incoming, etc=tmp / "standby-etc", start=False,
                                authorized=tmp / "sshd" / "authorized_keys", probe=lambda h, path: None)
            finally:
                sb._copy_tree = real_copy
                sb.revoke_primary = real_revoke
            started = svc.start(pctl, stby, NAME, wait=120)
            reg = sh("docker", "inspect", "--type", "container", "-f", "{{.State.Running}} {{range .Mounts}}{{.Name}}{{end}}",
                     standalone.REGISTRY_NAME).stdout.split() if (incoming / "volumes" / standalone.REGISTRY_NAME).is_dir() else None
            final = X("SELECT count(*), max(total) FROM orders", db="shop_production").strip()
            X('SET ROLE "shop_production"; INSERT INTO orders (total) VALUES (1000);', db="shop_production")
            after = X("SELECT count(*) FROM orders", db="shop_production").strip()
            link = sh("docker", "run", "--rm", "--network", "none", "-v", f"{VOL}:/v:ro", a.busybox, "sh", "-c",
                      "readlink /v/current; cat /v/current; stat -c %u /v/img/logo.svg").stdout.split()
            # the app's own uid writes its own file there (R11-35: with another remap range here, nobody owned it)
            wrote = sh("docker", "run", "--rm", "--network", "none", "--user", "10001:10001", "-v", f"{VOL}:/v", a.busybox,
                       "sh", "-c", "echo here >> /v/img/logo.svg && echo written")
            marker = (tmp / "standby-etc" / "platform-marker").read_text().strip()
        j = sb.promotion(incoming)
        o, rows = pr["override"] or {}, {r["store"]: r for r in pr["stores"]}
        check("unproven", "no check" in (refused or "") and follows == (True, True, False) and (tmp / "asked").exists()
              and pr["fencing"] == "stonith-unconfirmed" and (o.get("by"), o.get("reason")) == ("e2e", "its container was stopped by hand"),
              refused=(refused or "")[-160:], follows=follows, fencing=pr["fencing"], override=o)
        check("stores", rows[NAME]["way"] == "replayed" and rows[NAME]["as_of"] and rows[NAME]["last_write"] and rows[VOL]["files"] == 2
              and rows[VOL]["age"] is not None, stores=pr["stores"])
        b = json.loads((stby.state / "backup/status.json").read_text())
        check("backups", "run" not in b and b["inherited"]["from"] == os.uname().nodename and b["inherited"]["run"]["ts"] == "2026-12-30T02:00:00Z"
              and any("no backup of its own" in x for x in pr["next"]), record=b)
        # start=False: the data is promoted, nothing was booted, so the promotion is "data", not complete (R8-8)
        check("resume", bool(first) and "stopped at state" in first and "_promotion" in rewarm and not engine
              and pr["resumed"] and pr["generation"] == 1 and j["status"] == "data-promoted" and pr["promoted"] == "data"
              and pr["ready"]["data"] and not pr["ready"]["applications"] and f"db:{NAME}:left-recovery" in j["done"],
              first=first, rewarm=rewarm, engine=engine, status=j["status"], promoted=pr["promoted"])
        check("promote", final == "421\t999" and after == "422" and link == ["img/logo.svg", "logo", "10001"] and
              wrote.stdout.strip() == "written" and
              marker == "from the primary" and started.get("name") == NAME and reg in (None, ["true", "paas-registry"]),
              steps=pr["steps"], rows=final, link=link, wrote=(wrote.stdout + wrote.stderr).strip()[:120], registry=reg,
              caught_up=j.get("wal_caught_up"), remap=j.get("remap"), owners_moved=j.get("owners_moved"))
        shipped = sb.ship(pctl, prim, force=True)            # the old primary comes back and ships again
        fs = sb.primary_status(pctl, prim)["findings"]
        keys = (tmp / "sshd" / "authorized_keys").read_text()        # 0.26: its key writes nothing, and is answered
        check("fence", keys.count("\n") == 1 and keys.rstrip().endswith(" paas-standby-told") and "rrsync" not in keys
              and not shipped["heartbeat"] and shipped.get("took_over") and fencing.fenced(prim)
              and any(f["severity"] == "critical" for f in fs) and "revoke" in pr["done"],
              findings=[f["title"] for f in fs][:2], fence=(fencing.fenced(prim) or {}).get("why"))
    finally:
        daemon.terminate()
        cleanup(S)
    bad = [r["check"] for r in RESULTS if not r["ok"]]
    print(json.dumps({"passed": len(RESULTS) - len(bad), "failed": bad}))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
