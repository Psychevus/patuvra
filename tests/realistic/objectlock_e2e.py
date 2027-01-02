#!/usr/bin/env python3
"""The backups survive whoever holds the backups' own key (B-BACKUP, docs/runbooks/backup-restore.md), on a real S3 server
with Object Lock: MinIO, started here on loopback, and the real restic.

    sudo python3 tests/realistic/objectlock_e2e.py --minio /path/to/minio [--rclone /path/to/rclone] [--keep]

pctl's own backup writes into a bucket. Then an attacker with everything backup.env holds overwrites every object, deletes
every object, tries to delete every version (also with the bypass of governance mode) and to shorten every retention: with the backups' own key, which has
exactly the rights that backup-restore.md names, and then with the account owner's. Each case is a line of JSON; exit 1 on any failure.

  proven            the check after a backup says that the delete was refused, for how long, and that nobody can lift it
  attack            every object of the repository is overwritten and deleted: restic finds nothing (the attack is real)
  versions_stay     not one version of before the attack could be deleted, and no retention shortened
  came_back         the repository as of the moment before the attack, fetched over S3 (and with --rclone by the runbook's own
                    command); restic checks every byte of it, and the restored file is the one that was backed up
  the_owners_check  what an owner runs against their own provider (tools/provider/backup_lock.py) says yes to this bucket, and
                    names what is wrong with one in governance mode, one without a rule, and a key that may change the rule
  weaker_buckets    control: a bucket without versions, one without a default retention, one that keeps too short, and a
                    month begun before the retention was set are each called unprotected, and the first lost everything
MinIO publishes no binaries for every machine; it builds from its source with Go: go build github.com/minio/minio."""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1] / "pctl"), str(HERE)]
import backup_plant_e2e as plant  # noqa: E402
import s3lock  # noqa: E402
from backup_plant_e2e import RESULTS, all_of, check, pctl  # noqa: E402

import backupstate  # noqa: E402
import integrations as ig  # noqa: E402

KEY = {"AWS_ACCESS_KEY_ID": "e2e-owner", "AWS_SECRET_ACCESS_KEY": secrets.token_hex(16)}


class Minio:
    def __init__(self, binary: str, base: Path):
        with contextlib.closing(socket.socket()) as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"
        (base / "minio").mkdir(parents=True)
        self.log = open(base / "minio.log", "w")            # noqa: SIM115 - closed in stop()
        self.p = subprocess.Popen([binary, "server", str(base / "minio"), "--address", f"127.0.0.1:{self.port}", "--console-address",
                                   "127.0.0.1:0"], stdout=self.log, stderr=self.log, cwd=base,
                                  env={"HOME": str(base), "PATH": os.environ["PATH"], "MINIO_ROOT_USER": KEY["AWS_ACCESS_KEY_ID"],
                                       "MINIO_ROOT_PASSWORD": KEY["AWS_SECRET_ACCESS_KEY"], "MINIO_UPDATE": "off"})
        for _ in range(120):
            with contextlib.suppress(OSError):
                if urllib.request.urlopen(f"{self.url}/minio/health/live", timeout=2).status == 200:
                    return
            time.sleep(0.25)
        raise RuntimeError("MinIO did not start: " + (base / "minio.log").read_text()[-300:])

    def stop(self):
        self.p.terminate()
        self.p.wait(20)
        self.log.close()

    def limited(self, bucket: str) -> dict:
        """A key with the rights that backup-restore.md gives the backups' own, for an hour."""
        allow = lambda what, where: {"Effect": "Allow", "Action": [f"s3:{x}" for x in what], "Resource": [f"arn:aws:s3:::{where}"]}   # noqa: E731
        policy = {"Version": "2012-10-17", "Statement": [allow(["ListBucket"], bucket), allow(["GetObject", "PutObject", "DeleteObject", "GetObjectRetention"], f"{bucket}/*")]}
        body = urllib.parse.urlencode({"Action": "AssumeRole", "Version": "2011-06-15", "DurationSeconds": "3600", "Policy": json.dumps(policy)}).encode()
        head = ig.sigv4("POST", f"{self.url}/", self.at(bucket).cfg, body, region="us-east-1", service="sts") | {"Content-Type": "application/x-www-form-urlencoded"}
        code, _, raw = ig.http("POST", f"{self.url}/", head, body)
        if code != 200:
            raise RuntimeError(f"no limited key: {code} {raw[:200]!r}")
        got = lambda n: re.search(f"<{n}>([^<]*)<", raw.decode())[1]                                 # noqa: E731
        return {"AWS_ACCESS_KEY_ID": got("AccessKeyId"), "AWS_SECRET_ACCESS_KEY": got("SecretAccessKey"), "AWS_SESSION_TOKEN": got("SessionToken")}

    def at(self, bucket: str) -> s3lock.Bucket:
        return s3lock.Bucket(KEY, {"base": self.url, "bucket": bucket})

    def bucket(self, name: str, locked: bool = True, mode: str = "", days: int = 0) -> s3lock.Bucket:
        b = self.at(name)
        url = f"{self.url}/{name}"
        made = ig.http("PUT", url, ig.sigv4("PUT", url, b.cfg, region="us-east-1",
                                            extra={"x-amz-bucket-object-lock-enabled": "true"} if locked else None), b"")
        if made[0] != 200:
            raise RuntimeError(f"bucket {name}: {made}")
        if mode:
            self.default_retention(b, mode, days)
        return b

    def default_retention(self, b, mode: str, days: int) -> int:
        rule = f"<Rule><DefaultRetention><Mode>{mode}</Mode><Days>{days}</Days></DefaultRetention></Rule>" if mode else ""
        body = f"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>{rule}</ObjectLockConfiguration>".encode()
        return b.ask("PUT", "", "object-lock=", body)[0]


def versions(b, prefix: str) -> list[dict]:
    """Every version and delete marker below the prefix, newest first per key."""
    out, more = [], ""
    while True:
        code, _, xml = b.ask("GET", "", f"list-type=&max-keys=1000&prefix={urllib.parse.quote(prefix, safe='')}&versions={more}")
        if code != 200:
            raise RuntimeError(f"list versions: {code} {xml[:200]}")
        for kind, body in re.findall(r"<(Version|DeleteMarker)>(.*?)</\1>", xml, re.S):
            tag = lambda n: (re.search(rf"<{n}>([^<]*)</{n}>", body) or [None, ""])[1]           # noqa: E731, B023
            out.append({"key": tag("Key"), "id": tag("VersionId"), "marker": kind == "DeleteMarker", "size": int(tag("Size") or 0),
                        "at": dt.datetime.fromisoformat(tag("LastModified").replace("Z", "+00:00"))})
        if "<IsTruncated>true" not in xml:
            return out
        k, v = (re.search(rf"<{n}>([^<]*)</{n}>", xml)[1] for n in ("NextKeyMarker", "NextVersionIdMarker"))
        more = f"&key-marker={urllib.parse.quote(k, safe='')}&version-id-marker={urllib.parse.quote(v, safe='')}"


def world(base: Path, url: str, bucket: str, key: dict = KEY) -> plant.World:
    """backup_plant_e2e's small server, its backup.env sending monthly repositories to the bucket."""
    w = plant.World(base)
    (w.etc / "backup.env").write_text(f"RESTIC_REPOSITORY_BASE=s3:{url}/{bucket}\nRESTIC_EPOCH=monthly\n"
                                      f"RESTIC_PASSWORD_FILE={w.etc / 'keys' / 'restic.pass'}\nRESTIC_CACHE_DIR={base / 'cache'}\n"
                                      + "".join(f"{k}={v}\n" for k, v in key.items()))
    w.env = pctl.backup_env(w.ctx)
    return w


def attack(b, reader, prefix: str, before: list[dict]) -> dict:
    """What someone does who holds backup.env and wants the backups gone (reader: a key that may list what is left)."""
    keys = sorted({v["key"] for v in before})
    wrote = sum(b.ask("PUT", k, body=b"gone\n")[0] == 200 for k in keys)
    hid = sum(b.ask("DELETE", k)[0] in (200, 204) for k in keys)
    destroyed = shortened = 0
    soon = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    for v in before:
        q = "versionId=" + urllib.parse.quote(v["id"], safe="")
        for mode in ("COMPLIANCE", "GOVERNANCE"):
            body = f"<Retention><Mode>{mode}</Mode><RetainUntilDate>{soon}</RetainUntilDate></Retention>".encode()
            shortened += b.ask("PUT", v["key"], f"retention=&{q}", body, extra=s3lock.BYPASS)[0] == 200
        for extra in ({}, s3lock.BYPASS):
            destroyed += b.ask("DELETE", v["key"], q, extra=extra)[0] in (200, 204)
    left = {v["id"] for v in versions(reader, prefix)}
    return {"objects": len(keys), "overwritten": wrote, "deleted": hid, "versions_before": len(before), "shortened": shortened,
            "answered_deleted": destroyed, "versions_lost": sum(v["id"] not in left for v in before)}


def fetch(b, prefix: str, when: dt.datetime, to: Path) -> int:
    """Every object as it was at `when`, over S3 alone."""
    newest: dict[str, dict] = {}
    for v in versions(b, prefix):
        if v["at"] <= when and (v["key"] not in newest or v["at"] > newest[v["key"]]["at"]):
            newest[v["key"]] = v
    n = 0
    for k, v in newest.items():
        if v["marker"]:
            continue
        code, _, raw = ig.http("GET", url := f"{b.base}/{b.bucket}/{urllib.parse.quote(k)}?versionId={urllib.parse.quote(v['id'], safe='')}",
                               ig.sigv4("GET", url, b.cfg, region=b.region), timeout=60)
        if code != 200:
            raise RuntimeError(f"{k}: {code}")
        f = to / k[len(prefix):]
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(raw)
        n += 1
    return n


def restic(env: dict, repo: str, *args: str) -> subprocess.CompletedProcess:
    env = {k: v for k, v in env.items() if k != "RESTIC_CACHE_DIR"} | {"RESTIC_REPOSITORY": repo}
    return subprocess.run(["restic", "--no-cache", *args], env=env, capture_output=True, text=True, timeout=600)


def same_file(env: dict, repo: Path, w: plant.World, to: Path) -> dict:
    """Does this copy of the repository hold the backup? Every byte of it, and the file as it was."""
    whole = restic(env, str(repo), "check", "--read-data")
    got = restic(env, str(repo), "restore", "latest", "--tag", "paas", "--target", str(to))
    f = to / str(w.vol)[1:] / "orders.csv"
    return {"every_byte": whole.returncode, "restore": got.returncode,
            "same": f.is_file() and hashlib.sha256(f.read_bytes()).digest() == hashlib.sha256((w.vol / "orders.csv").read_bytes()).digest()}


def protected(m: Minio, base: Path, rclone: str | None) -> None:
    b = m.bucket("backups", mode="COMPLIANCE", days=45)
    low = m.limited("backups")
    w = world(base / "w", m.url, "backups", low)
    res = {}
    for _ in range(2):
        with all_of(w.patches()[1:]):
            res = pctl.backup_run(w.ctx)
    lock, epoch = res.get("lock") or {}, backupstate.backup_epoch()
    prot = ig.backup_protection(backupstate.backup_target(w.env["RESTIC_REPOSITORY"], True), lock)
    check("proven", lock.get("state") == "granted" and lock.get("immutable") is True and prot["protected"] and prot["immutable"],
          status=res.get("status"), lock=lock)
    before = [v for v in versions(b, f"{epoch}/") if not v["key"].startswith(f"{epoch}/locks/")]
    time.sleep(1.2)
    moment = dt.datetime.now(dt.timezone.utc)
    time.sleep(1.2)
    did = attack(s3lock.Bucket(low, {"base": m.url, "bucket": "backups"}), b, f"{epoch}/", before)
    owner = attack(b, b, f"{epoch}/", before)
    gone = restic(w.env, w.env["RESTIC_REPOSITORY"], "snapshots", "--no-lock")
    check("attack", did["overwritten"] == did["deleted"] == did["objects"] > 5 and gone.returncode != 0, **did,
          restic=gone.stderr.strip()[-120:])
    figures = ("versions_before", "versions_lost", "shortened", "answered_deleted")
    check("versions_stay", all(x["versions_lost"] == x["shortened"] == x["answered_deleted"] == 0 for x in (did, owner)),
          backups_key={k: did[k] for k in figures}, owners_key={k: owner[k] for k in figures})
    n = fetch(b, f"{epoch}/", moment, base / "back")
    back = same_file(w.env, base / "back", w, base / "restored")
    check("came_back", back == {"every_byte": 0, "restore": 0, "same": True}, objects=n, **back)
    if rclone:
        env = {"PATH": os.environ["PATH"], "HOME": str(base), "RCLONE_CONFIG_B_TYPE": "s3", "RCLONE_CONFIG_B_PROVIDER": "Minio",
               "RCLONE_CONFIG_B_ENDPOINT": m.url, "RCLONE_CONFIG_B_ACCESS_KEY_ID": KEY["AWS_ACCESS_KEY_ID"],
               "RCLONE_CONFIG_B_SECRET_ACCESS_KEY": KEY["AWS_SECRET_ACCESS_KEY"]}
        r = subprocess.run([rclone, "copy", "--s3-version-at", moment.strftime("%Y-%m-%dT%H:%M:%SZ"), f"b:backups/{epoch}",
                            str(base / "rback")], env=env, capture_output=True, text=True, timeout=300)
        back = same_file(w.env, base / "rback", w, base / "rrestored") if r.returncode == 0 else {}
        check("came_back_rclone", back == {"every_byte": 0, "restore": 0, "same": True}, rc=r.returncode, said=r.stderr.strip()[-200:], **back)


def owners_check(m: Minio, base: Path) -> None:
    """tools/provider/backup_lock.py on this server: what it says has to be so."""
    said = {}
    for name, how, low in (("test-good", {"mode": "COMPLIANCE", "days": 45}, True), ("test-owner", {"mode": "COMPLIANCE", "days": 45}, False),
                           ("test-governed", {"mode": "GOVERNANCE", "days": 45}, False), ("test-norule", {}, True), ("test-plain", {"locked": False}, True)):
        m.bucket(name, **how)
        for f, key in (("env", m.limited(name) if low else KEY), ("reader", KEY)):
            (base / f"{name}.{f}").write_text(f"RESTIC_REPOSITORY_BASE=s3:{m.url}/{name}\n" + "".join(f"{k}={v}\n" for k, v in key.items()))
            (base / f"{name}.{f}").chmod(0o600)
        r = subprocess.run([sys.executable, str(HERE.parents[1] / "tools/provider/backup_lock.py"), "--env", str(base / f"{name}.env"), "--reader", str(base / f"{name}.reader"),
                            "--admin", str(base / f"{name}.reader"), "--out", str(base / f"{name}.json")], capture_output=True, text=True, timeout=300)
        rep = json.loads((base / f"{name}.json").read_text())
        said[name] = {"exit": r.returncode, "not_as_needed": [s["step"] for s in rep["steps"] if s["ok"] is False], **({"could_not": rep["could_not"]} if "could_not" in rep else {})}
    good, owner, governed, norule, plain = (said[f"test-{n}"] for n in ("good", "owner", "governed", "norule", "plain"))
    check("the_owners_check", good == {"exit": 0, "not_as_needed": []} and owner == {"exit": 1, "not_as_needed": ["take the bucket's own rule away"]}
          and "the same with the bypass of governance mode" in governed["not_as_needed"] and "delete every version" not in governed["not_as_needed"]
          and norule["exit"] == 1 and norule["not_as_needed"][0].startswith("the bucket's rule keeps") and "every version is still there" in norule["not_as_needed"] and "delete every object" in plain["not_as_needed"], said=said)


def weaker(m: Minio, base: Path) -> None:
    said, lost = {}, None
    for name, how in (("plain", {"locked": False}), ("norule", {}), ("short", {"mode": "COMPLIANCE", "days": 7}),
                      ("governed", {"mode": "GOVERNANCE", "days": 45}), ("late", {})):
        b = m.bucket(name, **how)
        w = world(base / name, m.url, name)
        with all_of(w.patches()[1:]):
            res = pctl.backup_run(w.ctx)
            if name == "late":                       # the owner sets the rule when the month's repository is there already
                m.default_retention(b, "COMPLIANCE", 45)
                res["lock"] = pctl.backup_lock_check(w.ctx)
        said[name] = {k: res["lock"].get(k) for k in ("state", "detail")}
        if name == "plain":
            for k in {v["key"] for v in versions(b, "")}:
                b.ask("DELETE", k)
            lost = not versions(b, "")
    want = {"plain": "keeps no versions", "norule": "could be deleted", "short": "kept for 7 days", "governed": "bypass governance",
            "late": "before the bucket's retention was set"}
    check("weaker_buckets", bool(lost) and all(said[n]["state"] == "missing" and t in said[n]["detail"] for n, t in want.items()),
          plain_lost_everything=lost, said=said)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--minio", required=True)
    ap.add_argument("--rclone")
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    if not shutil.which("restic") or os.geteuid() != 0:
        print(json.dumps({"skipped": "needs root and restic"}))
        return 2
    base = Path(tempfile.mkdtemp(prefix="paas-objectlock-e2e-"))
    m = Minio(a.minio, base)
    try:
        print(json.dumps({"restic": subprocess.run(["restic", "version"], capture_output=True, text=True).stdout.strip(),
                          "minio": subprocess.run([a.minio, "--version"], capture_output=True, text=True).stdout.splitlines()[0],
                          "tree": pctl.VERSION}), flush=True)
        for name, fn in (("protected", lambda: protected(m, base, a.rclone)), ("the_owners_check", lambda: owners_check(m, base)), ("weaker_buckets", lambda: weaker(m, base))):
            try:
                fn()
            except Exception as e:  # noqa: BLE001 - a case that could not be made is a failure with its reason
                check(name, False, error=f"{type(e).__name__}: {e}"[:300])
    finally:
        m.stop()
        if not a.keep:
            shutil.rmtree(base, ignore_errors=True)
    failed = [r["check"] for r in RESULTS if not r["ok"]]
    print(json.dumps({"passed": len(RESULTS) - len(failed), "of": len(RESULTS), "failed": failed}), flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
