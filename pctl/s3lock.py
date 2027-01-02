"""Deletion protection of the backups on any S3 server with Object Lock (AWS, MinIO, Backblaze B2's S3 door, Wasabi,
Ceph...), proven instead of believed: `pctl backup verify-lock`, and after each backup.

Cloudflare R2 has bucket locks and no versions; its proof is a refused delete (integrations.r2_verify_lock). S3 Object
Lock works on versions: a plain delete succeeds on a locked object and only hides it behind a delete marker, so what is
tried here is what an attacker would have to do, the delete of the version itself, with the backups' own key from
backup.env. The harmless object it is tried on (<month>/lockprobe) is one restic never reads.

Proven means: the version could not be deleted, also not with the bypass of governance mode, and the bucket keeps a
new version for at least 31 days. A snapshot of the 31st still needs what was uploaded on the 1st (the repositories
are monthly, backup-restore.md), so a shorter retention protects a part of each backup, which is none.

In compliance mode nobody lifts the retention, the account's owner included: the only mode in which the lock does not
depend on where the administrator's key is kept ("immutable" below)."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import re
import urllib.parse

import integrations as ig

KEEP_DAYS = 31                       # the longest month: every object a snapshot needs was uploaded in its month
REFUSED = (403, 409)                 # a write or a plain delete on a server without versions: as R2 says it
NO_CONFIGURATION = ("MalformedXML", "MalformedXMLError", "InvalidArgument")        # AWS; others; MinIO: of the text, so the key may
BYPASS = {"x-amz-bypass-governance-retention": "true"}


def location(repository: str) -> dict | None:
    """Where an s3: repository of restic lies: {"base": scheme and host (and port), "bucket", "path": below the bucket}."""
    if not repository.startswith("s3:"):
        return None
    rest = repository[3:]
    scheme, there, rest = rest.partition("://") if "://" in rest else ("https", "://", rest)
    host, _, path = rest.partition("/")
    bucket, _, path = path.partition("/")
    if not host or not bucket or "@" in host:
        return None
    return {"base": f"{scheme}://{host}", "bucket": bucket, "path": path.strip("/")}


def region(vals: dict, base: str) -> str:
    """The region a request is signed for: backup.env's, else the one in an AWS host's name, else the usual default."""
    named = re.search(r"(?:^|\.)s3[.-](?:dualstack\.)?([a-z]{2}(?:-[a-z]+)+-\d)\.amazonaws\.com", urllib.parse.urlsplit(base).netloc)
    return vals.get("AWS_DEFAULT_REGION") or vals.get("AWS_REGION") or (named[1] if named else "us-east-1")


class Bucket:
    """The few requests of the proof, signed with the backups' key."""

    def __init__(self, vals: dict, where: dict):
        self.base, self.bucket, self.region = where["base"], where["bucket"], region(vals, where["base"])
        self.cfg = {"access_key_id": vals.get("AWS_ACCESS_KEY_ID", ""), "secret_access_key": vals.get("AWS_SECRET_ACCESS_KEY", "")}
        self.token = vals.get("AWS_SESSION_TOKEN")

    def ask(self, method: str, key: str, query: str = "", body: bytes = b"", extra: dict | None = None) -> tuple[int, dict, str]:
        """(status, headers in lower case, body). A server that says which region it is in is asked once more there."""
        url = f"{self.base}/{self.bucket}/{urllib.parse.quote(key)}" + (f"?{query}" if query else "")
        amz = {**(extra or {}), **({"x-amz-security-token": self.token} if self.token else {})}
        for _ in range(2):
            headers = ig.sigv4(method, url, self.cfg, body, region=self.region, extra=amz)
            if method in ("PUT", "POST"):       # asked for where the bucket sets a retention
                headers["Content-MD5"] = base64.b64encode(hashlib.md5(body, usedforsecurity=False).digest()).decode()
            code, got, raw = ig.http(method, url, headers, body if method in ("PUT", "POST") else None)
            text = raw.decode("utf-8", "replace")
            other = _tag(text, "Region") if code == 400 else None
            if not other or other == self.region or not re.fullmatch(r"[a-z0-9-]{1,40}", other):
                break
            self.region = other
        return code, {k.lower(): v for k, v in got.items()}, text


def _tag(xml: str, name: str) -> str | None:
    """One element's text. The answers read here are flat and small; nothing is parsed that could name an entity."""
    m = re.search(rf"<{name}>([^<]{{1,200}})</{name}>", xml)
    return m[1].strip() if m else None


def _said(code: int, text: str) -> str:
    what = _tag(text, "Code")
    there = _tag(text, "Endpoint")
    return f"{code}{' ' + what if what else ''}" + (f", the bucket is at {there}" if there else "")


def _until(text: str) -> dt.datetime | None:
    try:
        t = dt.datetime.fromisoformat(str(_tag(text, "RetainUntilDate")).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else None


def verify(bucket, key: str, now: dt.datetime | None = None) -> dict:
    """Try to destroy one new object the way an attacker with the backups' key would, and look whether the month's
    repository was made under the same rule (a default retention covers only what is uploaded after it was set).
    {"state": granted | missing | unknown, "detail", "mode", "kept_days", "immutable"}; `bucket`: a Bucket."""
    now = now or dt.datetime.now(dt.timezone.utc)
    month = key.rsplit("/", 1)[0]
    code, headers, text = bucket.ask("PUT", key, body=b"deletion-protection probe\n")
    said = _said(code, text)
    if code in REFUSED:                        # there already and locked, on a server without versions? As on R2
        code, headers, _ = bucket.ask("HEAD", key)
    if code not in (200, 201) or said[:3] in map(str, REFUSED) and headers.get("x-amz-version-id"):
        return {"state": "unknown", "detail": f"the test object could not be written ({said})"}
    version = headers.get("x-amz-version-id")
    if not version or version == "null":
        return _without_versions(bucket, key, month)
    v = "versionId=" + urllib.parse.quote(version, safe="-_.~")
    code, _, text = bucket.ask("GET", key, f"retention&{v}")
    mode, until = (_tag(text, "Mode"), _until(text)) if code == 200 else (None, None)
    days = round((until - now).total_seconds() / 86400, 1) if until else None
    for extra in ({}, BYPASS):
        code, _, text = bucket.ask("DELETE", key, v, extra=extra)
        if code in (200, 204):
            return {"state": "missing", "mode": mode, "kept_days": days, "detail":
                    f"a version in {month}/ could be deleted with the backups' own key" + (
                        ": it may bypass governance mode; take s3:BypassGovernanceRetention from it, or use compliance mode" if extra else
                        ": the bucket sets no retention for new objects (Object Lock's default retention, backup-restore.md)")}
        # what the refusal is called differs (403 AccessDenied on AWS, 400 InvalidRequest on MinIO): the version that is
        # still there is what counts, and a server that only failed to answer has refused nothing
        if code in (408, 429) or code >= 500 or bucket.ask("HEAD", key, v)[0] != 200:
            return {"state": "unknown", "mode": mode, "kept_days": days,
                    "detail": f"the test delete got no clear answer ({_said(code, text)})"}
    if until is None:
        return {"state": "unknown", "mode": None, "kept_days": None, "detail":
                f"the delete of a version in {month}/ was refused, but for how long is not known: allow the backups' key "
                "s3:GetObjectRetention, and set the bucket's default retention"}
    if days < KEEP_DAYS - 0.1:
        return {"state": "missing", "mode": mode, "kept_days": days, "detail":
                f"new objects are kept for {days:g} days: a snapshot needs what was uploaded since the month began, so the "
                f"bucket's default retention has to be {KEEP_DAYS} days or more"}
    code, _, text = bucket.ask("GET", f"{month}/config", "retention")            # restic's first object of the month
    if code != 200 and _tag(text, "Code") != "NoSuchKey" or code == 200 and (_until(text) or now) <= now:
        return {"state": "missing", "mode": mode, "kept_days": days, "detail":
                f"new objects are kept, but {month}/ was begun before the bucket's retention was set (or it has run out): "
                "what it holds from then can be deleted; next month's repository is protected from its first object"}
    may = rule_can_be_changed(bucket)
    if may:
        return {"state": "missing", "mode": mode, "kept_days": days, "detail":
                f"what {month}/ holds is kept, but the backups' own key may change the bucket's rule: whoever has it can leave the next month's "
                "repository without protection. Take s3:PutBucketObjectLockConfiguration from it (backup-restore.md)"}
    return {"state": "granted", "mode": mode, "kept_days": days, "immutable": mode == "COMPLIANCE" and may is False, "detail":
            f"the delete of a version in {month}/ was refused; new objects are kept {days:g} days in {str(mode).lower()} mode"
            + (", which nobody can shorten" if mode == "COMPLIANCE" else " (an administrator of the account can lift it)")
            + ("" if may is False else ". Whether the backups' key may change the bucket's rule for the next month was not answered")}


def rule_can_be_changed(bucket) -> bool | None:
    """May this key take the bucket's default retention away? Up to 0.27 nobody asked, and the highest level was shown for a key that may (R15-38).
    What is sent is no configuration and changes nothing: a server says whether the key may before it reads what it wants. None: it says neither."""
    code, _, text = bucket.ask("PUT", "", "object-lock=", b"may this key change the rule?")
    return False if code in (401, 403) else True if code == 200 or code == 400 and _tag(text, "Code") in NO_CONFIGURATION else None


def _without_versions(bucket, key: str, month: str) -> dict:
    """A server with a lock of its own on a bucket without versions: a plain delete must fail, as on R2."""
    code, _, text = bucket.ask("DELETE", key)
    if code in REFUSED:
        return {"state": "granted", "mode": None, "kept_days": None, "immutable": None, "detail":
                f"delete in {month}/ refused ({_said(code, text)}): this month's backups survive a compromised host"}
    return {"state": "missing", "mode": None, "kept_days": None, "detail":
            f"delete in {month}/ succeeded ({code}) and the bucket keeps no versions: what is deleted there is gone. "
            "Object Lock needs a bucket made with it (backup-restore.md)"}
