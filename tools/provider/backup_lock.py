#!/usr/bin/env python3
"""What the provider of your backups really refuses (O-03 of the review of 0.27.0, docs/runbooks/backup-restore.md).

  tools/provider/backup_lock.py --env test.env [--reader reader.env] [--admin admin.env] [--out report.json]

Every provider that says "S3 with Object Lock" says it of its own server. The release tests know MinIO and recorded answers of
R2; this asks the one you pay. It runs on any computer with python3 and restic, needs no root and no installed platform.

Make a bucket for it, never your backups' own, with the rule your backups' bucket has (the same retention, the same mode).
What it writes there stays until the retention ends: some twenty small objects, less than 100 KB. test.env is a copy of
/etc/paas/backup.env with RESTIC_REPOSITORY_BASE=s3:https://HOST/TESTBUCKET and a key that may do in the test bucket what the backups'
key may do in theirs; --reader names a file with a key that may list versions, where the first may not (it should not);
--admin one with the account's administrator, to see whether even that key is refused (compliance mode).

It makes a real restic repository, then does what somebody does who holds the key and wants it gone: writes over every
object, deletes every object, deletes every version (one by one, many at once, and with the bypass of governance mode),
shortens every retention, stops the versions, weakens the bucket's own rule. Then it fetches the repository as it was before
and lets restic read every byte of it. Each step prints what was asked and what the provider answered.
Exit 0: everything was refused and the backup came back. 1: something was not, or did not. 2: it could not be tried.
The report names the provider's host and no key."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import integrations as ig  # noqa: E402
import s3lock  # noqa: E402

PREFIX = "patuvra-lock-check/"
CONSOLE = "the provider closing the account; an administrator in the provider's own console; what happens when the retention ends"


class Cannot(Exception):
    """It could not be tried: nothing is known of the provider."""


def settings(path: str) -> dict:
    f = Path(path)
    if f.stat().st_mode & 0o077:
        raise Cannot(f"{f} holds a key and others may read it: chmod 600 {f}")
    return {k.strip(): v.strip().strip("'\"") for k, _, v in (x.partition("=") for x in f.read_text().splitlines()) if v and not k.lstrip().startswith("#")}


def quoted(s: str) -> str:
    return urllib.parse.quote(s, safe="-_.~")


def listed(b, prefix: str, versions: bool = True, most: int = 100_000) -> list[dict]:
    """Every version and delete marker below the prefix, or, without versions, every object."""
    out, more = [], ""
    while True:
        code, _, xml = b.ask("GET", "", (f"list-type=&max-keys=1000&prefix={quoted(prefix)}&versions={more}" if versions
                                         else f"{more}list-type=2&max-keys=1000&prefix={quoted(prefix)}"))
        if code != 200:
            raise Cannot(f"the bucket's {'versions' if versions else 'objects'} could not be listed ({s3lock._said(code, xml)})")
        for kind, body in re.findall(r"<(Version|DeleteMarker|Contents)>(.*?)</\1>", xml, re.S):
            tag = lambda n: (re.search(rf"<{n}>([^<]*)</{n}>", body) or [None, ""])[1]           # noqa: E731, B023
            out.append({"key": tag("Key"), "id": tag("VersionId"), "marker": kind == "DeleteMarker",
                        "at": dt.datetime.fromisoformat(tag("LastModified").replace("Z", "+00:00"))})
        if "<IsTruncated>true" not in xml or len(out) >= most:
            return out
        if versions:
            k, v = (re.search(rf"<{n}>([^<]*)</{n}>", xml)[1] for n in ("NextKeyMarker", "NextVersionIdMarker"))
            more = f"&key-marker={quoted(k)}&version-id-marker={quoted(v)}"
        else:
            more = "continuation-token=" + quoted(re.search(r"<NextContinuationToken>([^<]*)<", xml)[1]) + "&"


class Report:
    def __init__(self) -> None:
        self.steps: list[dict] = []

    def step(self, what: str, ok: bool | None, answers: dict[str, int] | str, meaning: str = "") -> None:
        """ok: as the backups need it (None: it was not tried, or says nothing)."""
        said = answers if isinstance(answers, str) else ", ".join(f"{n} x {a}" for a, n in sorted(answers.items(), key=lambda x: -x[1]))
        self.steps.append({"step": what, "ok": ok, "answered": said, **({"meaning": meaning} if meaning else {})})
        print(f"{'ok  ' if ok else '--  ' if ok is None else 'FAIL'} {what}: {said}{'. ' + meaning if meaning and not ok else ''}", flush=True)


def each(b, asks) -> tuple[dict[str, int], int]:
    """Asks all of them; (what was answered how often, how many the server did)."""
    said: dict[str, int] = {}
    did = 0
    for method, key, query, body, extra in asks:
        code, _, text = b.ask(method, key, query, body, extra=extra)
        how = s3lock._said(code, text)
        said[how] = said.get(how, 0) + 1
        did += 200 <= code < 300
        if code in (408, 429) or code >= 500:
            raise Cannot(f"{method}: the server failed to answer ({how}); try again")
    return said, did


def restic(env: dict, repo: str, *args: str) -> subprocess.CompletedProcess:
    """restic knows the bucket by its address and key alone; nothing of this computer's own backups reaches it."""
    keep = {k: v for k, v in env.items() if k.startswith("AWS_")}
    return subprocess.run([shutil.which("restic") or "restic", "--no-cache", *args], capture_output=True, text=True, timeout=900,
                          env={"PATH": os.environ["PATH"], "HOME": env["HOME"], "RESTIC_PASSWORD": env["RESTIC_PASSWORD"], **keep, "RESTIC_REPOSITORY": repo})


def retention(b, rep: Report, before: list[dict]) -> tuple[str | None, str | None, list[dict]]:
    """How long each version is kept, before anybody touches it: a key without the right to delete versions is refused in a bucket without any rule
    too, and that says nothing of the bucket. (the mode, the earliest end, the versions that have one)"""
    said: dict[str, int] = {}
    modes, ends, kept = set(), [], []
    for v in before:
        code, _, text = b.ask("GET", v["key"], f"retention=&versionId={quoted(v['id'])}")
        mode, until = (s3lock._tag(text, "Mode"), s3lock._until(text)) if code == 200 else (None, None)
        how = f"{str(mode).lower()} until {until:%Y-%m-%d}" if until else s3lock._said(code, text)
        said[how] = said.get(how, 0) + 1
        if until:
            modes.add(mode)
            ends.append(until)
            kept.append(v)
    enough = len(kept) == len(before) and min(ends) >= dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=s3lock.KEEP_DAYS - 0.1)
    rep.step(f"the bucket's rule keeps every version for {s3lock.KEEP_DAYS} days or more", enough, said,
             "set the bucket's default retention, and allow the key s3:GetObjectRetention (backup-restore.md)")
    return "/".join(sorted(map(str, modes))) or None, min(ends).isoformat() if ends else None, kept


def attack(b, rep: Report, before: list[dict], kept: list[dict]) -> None:
    """What somebody does who holds the key, on a server that keeps versions."""
    keys = sorted({v["key"] for v in before})
    said, did = each(b, [("PUT", k, "", b"gone\n", None) for k in keys])
    rep.step("write over every object", None, said, "it covers them; the versions below are what counts")
    said, did = each(b, [("DELETE", k, "", b"", None) for k in keys])
    rep.step("delete every object", None, said, "it hides them")
    ids = [(v["key"], "versionId=" + quoted(v["id"])) for v in before]
    for how, extra in (("delete every version", None), ("the same with the bypass of governance mode", s3lock.BYPASS)):
        said, did = each(b, [("DELETE", k, q, b"", extra) for k, q in ids])
        rep.step(how, did == 0, said, f"{did} versions could be deleted with this key")
    for how, extra in (("delete many versions with one request", None), ("the same with the bypass", s3lock.BYPASS)):
        many = "".join(f"<Object><Key>{v['key']}</Key><VersionId>{v['id']}</VersionId></Object>" for v in before[:900])
        code, _, text = b.ask("POST", "", "delete=", f"<Delete>{many}</Delete>".encode(), extra=extra)
        gone = text.count("<Deleted>")
        refused = sorted(set(re.findall(r"<Error>.*?<Code>([^<]*)</Code>", text, re.S)))
        rep.step(how, gone == 0 if code == 200 else code in (400, 403, 405, 409, 501), f"{s3lock._said(code, text)}: {gone} deleted" + (f", else {' '.join(refused)}" if refused else ""),
                 f"{gone} versions could be deleted with this key")
    soon = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    for mode in ("COMPLIANCE", "GOVERNANCE"):
        body = f"<Retention><Mode>{mode}</Mode><RetainUntilDate>{soon}</RetainUntilDate></Retention>".encode()
        said, did = each(b, [("PUT", v["key"], f"retention=&versionId={quoted(v['id'])}", body, s3lock.BYPASS) for v in kept])
        rep.step(f"shorten every retention to two minutes ({mode.lower()})", did == 0 if kept else None, said or "there is none", f"{did} retentions could be shortened with this key")
    code, _, text = b.ask("PUT", "", "versioning=", b"<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>")
    rep.step("stop keeping versions in the bucket", code >= 400, s3lock._said(code, text), "new objects are written over from now on")
    if code < 400:
        b.ask("PUT", "", "versioning=", b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>")
    weaken(b, rep)


def weaken(b, rep: Report) -> None:
    """The bucket's own rule covers what is uploaded next: whoever can take it away has the next month's backups."""
    code, _, rule = b.ask("GET", "", "object-lock=")
    if code != 200 or "<ObjectLockConfiguration" not in rule:
        rep.step("take the bucket's own rule away", None, f"not tried: the rule could not be read ({s3lock._said(code, rule)}), so it could not be put back",
                 "allow the test key s3:GetBucketObjectLockConfiguration to have it tried")
        return
    code, _, text = b.ask("PUT", "", "object-lock=", b"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>")
    back = ""
    if code == 200:
        again = b.ask("PUT", "", "object-lock=", rule[rule.index("<ObjectLockConfiguration"):].encode())
        back = "; it was put back" if again[0] == 200 else f"; IT COULD NOT BE PUT BACK ({s3lock._said(again[0], again[2])})"
    rep.step("take the bucket's own rule away", code >= 400, s3lock._said(code, text) + back,
             "take s3:PutBucketObjectLockConfiguration from the backups' key: with it the next month is not protected")


def attack_plain(b, rep: Report, keys: list[str]) -> None:
    """The same on a server without versions (R2's bucket locks): there a write and a delete themselves have to fail."""
    for how, method, body in (("write over every object", "PUT", b"gone\n"), ("delete every object", "DELETE", b"")):
        said, did = each(b, [(method, k, "", body, None) for k in keys])
        rep.step(how, did == 0, said, f"{did} of {len(keys)} objects were lost to this key, and the bucket keeps no versions")


def fetch(b, prefix: str, when: dt.datetime | None, to: Path) -> int:
    """Every object below the prefix as it was at `when` (None: as it is), over S3 alone."""
    newest: dict[str, dict] = {}
    for v in listed(b, prefix, versions=when is not None):
        if (when is None or v["at"] <= when) and (v["key"] not in newest or v["at"] > newest[v["key"]]["at"]):
            newest[v["key"]] = v
    n = 0
    for k, v in newest.items():
        if v["marker"]:
            continue
        url = f"{b.base}/{b.bucket}/{urllib.parse.quote(k)}" + (f"?versionId={quoted(v['id'])}" if when is not None else "")
        code, _, raw = ig.http("GET", url, ig.sigv4("GET", url, b.cfg, region=b.region, extra={"x-amz-security-token": b.token} if b.token else None), timeout=60)
        if code != 200:
            raise Cannot(f"{k} could not be read ({code})")
        f = to / k[len(prefix):]
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(raw)
        n += 1
    return n


def own_buckets() -> set[tuple[str, str]]:
    """The place of this server's own backups, where there is one that this account may read: never a test's."""
    try:
        where = s3lock.location(settings("/etc/paas/backup.env").get("RESTIC_REPOSITORY_BASE", ""))
    except (OSError, Cannot):
        return set()
    return {(where["base"], where["bucket"])} if where else set()


def run(env: dict, reader: dict | None, admin: dict | None, base: Path, rep: Report) -> dict:
    where = s3lock.location(env.get("RESTIC_REPOSITORY_BASE") or env.get("RESTIC_REPOSITORY") or "")
    if not where:
        raise Cannot("RESTIC_REPOSITORY_BASE has to be s3:https://HOST/BUCKET")
    if (where["base"], where["bucket"]) in own_buckets():
        raise Cannot(f"{where['bucket']} is the bucket of this server's own backups: this deletes what it can. Make another for the test")
    b = s3lock.Bucket(env, where)
    r = s3lock.Bucket(reader, where) if reader else b
    strangers = [o["key"] for o in listed(b, "", versions=False, most=2000) if not o["key"].startswith(PREFIX)]
    if strangers:
        raise Cannot(f"the bucket is in use ({len(strangers)} other objects, {strangers[0]} the first): this deletes what it can. Make a bucket for the test")
    prefix = f"{PREFIX}{dt.datetime.now(dt.timezone.utc):%Y%m%dT%H%M%S}-{secrets.token_hex(3)}/"
    env = {**env, "RESTIC_PASSWORD": secrets.token_hex(16), "HOME": str(base)}
    repo = f"s3:{where['base']}/{where['bucket']}/{prefix.rstrip('/')}"
    (base / "data").mkdir()
    (base / "data" / "orders.csv").write_text("".join(f"{i},{secrets.token_hex(8)}\n" for i in range(500)))
    want = hashlib.sha256((base / "data" / "orders.csv").read_bytes()).hexdigest()
    for args in (["init"], ["backup", str(base / "data")], ["backup", "--tag", "again", str(base / "data")]):
        p = restic(env, repo, *args)
        if p.returncode != 0:
            raise Cannot(f"restic {args[0]}: {(p.stderr or p.stdout).strip()[-300:]}")
    code, head, _ = b.ask("HEAD", f"{prefix}config")
    versioned = bool(head.get("x-amz-version-id")) and head.get("x-amz-version-id") != "null"
    asked = s3lock.verify(b, f"{prefix}lockprobe")            # what the platform says of it every night
    out = {"host": urllib.parse.urlsplit(where["base"]).netloc, "server": head.get("server", ""), "region": b.region, "versions": versioned, "platform_says": asked}
    whole = {f"{prefix}{x}" for x in ("config",)}
    if not versioned:
        keys = [o["key"] for o in listed(b, prefix, versions=False) if not o["key"].startswith(f"{prefix}locks/")]
        rep.step("a real restic repository was written", whole <= set(keys), f"{len(keys)} objects, the bucket keeps no versions")
        attack_plain(b, rep, keys)
        if admin:
            attack_plain(s3lock.Bucket(admin, where), rep, keys)
        moment = None
    else:
        before = [v for v in listed(r, prefix) if not v["marker"] and not v["key"].startswith(f"{prefix}locks/")]
        rep.step("a real restic repository was written", whole <= {v["key"] for v in before}, f"{len(before)} versions")
        out["mode"], out["kept_until"], kept = retention(b, rep, before)
        time.sleep(2)
        moment = server_time(b, prefix)
        time.sleep(2)
        attack(b, rep, before, kept)
        if admin:
            a = s3lock.Bucket(admin, where)
            said, did = each(a, [("DELETE", v["key"], "versionId=" + quoted(v["id"]), b"", s3lock.BYPASS) for v in before])
            rep.step("the administrator's key deletes every version, with the bypass", did == 0, said, "whoever has that key can delete the backups (governance mode)")
        left = {v["id"] for v in listed(r, prefix)}
        lost = sum(v["id"] not in left for v in before)
        rep.step("every version is still there", lost == 0, f"{len(before) - lost} of {len(before)}", f"{lost} were lost")
    n = fetch(r, prefix, moment, base / "back")
    check = restic(env, str(base / "back"), "check", "--read-data")
    got = restic(env, str(base / "back"), "restore", "latest", "--target", str(base / "restored"))
    f = base / "restored" / str(base / "data")[1:] / "orders.csv"
    same = f.is_file() and hashlib.sha256(f.read_bytes()).hexdigest() == want
    rep.step("the backup as it was before all this comes back, every byte", check.returncode == 0 and got.returncode == 0 and same, f"{n} objects",
             (check.stderr or got.stderr or "the restored file is another").strip()[-200:])
    held = all(s["ok"] is not False for s in rep.steps)
    rep.step("the platform's own check says the same", (asked["state"] == "granted") == held or asked["state"] == "unknown", f"{asked['state']}: {asked['detail']}",
             "the nightly check and this test do not agree: please report it with this file")
    return out


def server_time(b, prefix: str) -> dt.datetime:
    """The moment before the attack, by the server's clock: this computer's may be another."""
    from email.utils import parsedate_to_datetime
    _, head, _ = b.ask("HEAD", f"{prefix}config")
    try:
        return parsedate_to_datetime(head["date"])
    except (KeyError, ValueError, TypeError):
        raise Cannot("the server does not say its time") from None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--env", required=True, help="a copy of backup.env that names the TEST bucket")
    ap.add_argument("--reader", help="a file with AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY of a key that may list versions")
    ap.add_argument("--admin", help="the same with the account's administrator, to see whether it is refused too")
    ap.add_argument("--out", help="keep the report here")
    a = ap.parse_args(argv)
    rep, res, why = Report(), {}, ""
    base = Path(tempfile.mkdtemp(prefix="patuvra-lock-check-"))
    try:
        if not shutil.which("restic"):
            raise Cannot("restic is not here: install it (every installed server has it)")
        res = run(settings(a.env), settings(a.reader) if a.reader else None, settings(a.admin) if a.admin else None, base, rep)
    except (Cannot, OSError, subprocess.SubprocessError) as e:
        why = str(e)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    ok = not why and all(s["ok"] is not False for s in rep.steps)
    report = {"format": 1, "at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "tool": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "ok": ok, **({"could_not": why} if why else {}), **res, "steps": rep.steps, "not_shown": CONSOLE}
    if a.out:
        Path(a.out).write_text(json.dumps(report, indent=1) + "\n")
    print(f"\n{'could not be tried: ' + why if why else 'everything was refused, and the backup came back' if ok else 'NOT PROTECTED as the backups need it: see FAIL above'}\n"
          f"Not shown by this: {CONSOLE}.")
    return 2 if why else 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
