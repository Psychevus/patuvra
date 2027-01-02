"""Requests to an S3 store, signed as AWS's Signature Version 4 wants them: for a request of the platform's own (`headers`), and as an address that
says by itself who may read what until when (`link`). Imports nothing of the platform."""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import urllib.parse

SAFE = "-_.~"
ANYTHING = "UNSIGNED-PAYLOAD"


def written(key: str | bytes) -> str:
    """A key as it stands in an address."""
    return urllib.parse.quote(key, safe="/" + SAFE)


def _path(path: str) -> str:
    """As it is signed: each byte of a name once in %XX. What is in an address already is not written that way a second time."""
    return written(urllib.parse.unquote_to_bytes(path or "/"))


def _query(pairs) -> str:
    return "&".join(f"{urllib.parse.quote(k, safe=SAFE)}={urllib.parse.quote(v, safe=SAFE)}" for k, v in sorted(pairs))


def _signature(secret: str, scope: str, when: str, canon: str) -> str:
    said = "\n".join(["AWS4-HMAC-SHA256", when, scope, hashlib.sha256(canon.encode()).hexdigest()])
    k = ("AWS4" + secret).encode()
    for part in scope.split("/"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    return hmac.new(k, said.encode(), hashlib.sha256).hexdigest()


def headers(method: str, url: str, cfg: dict, body: bytes = b"", now: dt.datetime | None = None, region: str = "auto", service: str = "s3",
            extra: dict | None = None) -> dict:
    """The headers of one request (R2 uses region 'auto'). `extra`: more of them, signed too."""
    extra = {k.lower(): v for k, v in (extra or {}).items()}
    now = now or dt.datetime.now(dt.timezone.utc)
    u = urllib.parse.urlsplit(url)
    amz, payload = now.strftime("%Y%m%dT%H%M%SZ"), hashlib.sha256(body).hexdigest()
    has = {"host": u.netloc, "x-amz-content-sha256": payload, "x-amz-date": amz, **extra}
    signed = ";".join(sorted(has))
    canon = "\n".join([method, _path(u.path), _query(urllib.parse.parse_qsl(u.query, keep_blank_values=True)),
                       "".join(f"{k}:{has[k]}\n" for k in sorted(has)), signed, payload])
    scope = f"{amz[:8]}/{region}/{service}/aws4_request"
    sig = _signature(cfg["secret_access_key"], scope, amz, canon)
    return {"Authorization": f"AWS4-HMAC-SHA256 Credential={cfg['access_key_id']}/{scope}, SignedHeaders={signed}, Signature={sig}",
            "x-amz-content-sha256": payload, "x-amz-date": amz, **extra}


def link(method: str, url: str, cfg: dict, seconds: int = 600, now: dt.datetime | None = None, region: str = "auto") -> str:
    """An address that does this one thing for whoever has it, until its time is over."""
    now = now or dt.datetime.now(dt.timezone.utc)
    u, amz = urllib.parse.urlsplit(url), now.strftime("%Y%m%dT%H%M%SZ")
    scope = f"{amz[:8]}/{region}/s3/aws4_request"
    asked = _query([*urllib.parse.parse_qsl(u.query, keep_blank_values=True), ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"), ("X-Amz-Date", amz),
                    ("X-Amz-Credential", f"{cfg['access_key_id']}/{scope}"), ("X-Amz-Expires", str(seconds)), ("X-Amz-SignedHeaders", "host")])
    path = _path(u.path)
    canon = "\n".join([method, path, asked, f"host:{u.netloc}\n", "host", ANYTHING])
    return f"{u.scheme}://{u.netloc}{path}?{asked}&X-Amz-Signature={_signature(cfg['secret_access_key'], scope, amz, canon)}"
