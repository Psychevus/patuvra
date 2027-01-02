"""The signatures of an image, asked of the registry it comes from; the rules for them and what is done with them are imagetrust.py's.

Both forms that cosign writes are looked for: the bundle of 3.x, which the registry lists as referring to the image (or in a tag of its own where a registry has no
such list), and the signature of 2.x in the tag sha256-....sig. Nothing is judged while it is read.
"""
from __future__ import annotations

import base64
import hashlib
import time
from pathlib import Path

import images
import imagetrust
from imagetrust import DIGEST_RE, SignError, _json

BUNDLE = "application/vnd.dev.sigstore.bundle"
SIMPLE = "dev.cosignproject.cosign/signature"
MOST, SMALL = 8, 1 << 20                               # signatures looked at, and the most bytes of one


def _referrers(up, digest: str) -> list[str]:
    for path in (f"referrers/{digest}", f"manifests/{digest.replace(':', '-')}"):       # what a registry without referrers has instead
        try:
            idx = _json(up.get(path, images.INDEX_TYPES[0], lambda r: r.read(SMALL)))
        except images.ImageError as e:
            if not _no_such(e):
                raise
            continue
        got = [str(m.get("digest")) for m in idx.get("manifests") or [] if isinstance(m, dict) and str(m.get("artifactType") or BUNDLE).startswith(BUNDLE)]
        if got:
            return [d for d in got if DIGEST_RE.match(d)][:MOST]
    return []


def _no_such(e: BaseException) -> bool:
    return getattr(e.__cause__, "code", None) in (400, 404, 405)


def fetch(up, digest: str) -> list[dict]:
    """Every signature the registry has for this digest, not judged. Only "no such thing" is none: a registry that does not answer is an ImageError."""
    out = []

    def blob(d: dict) -> bytes:
        if not DIGEST_RE.match(str(d.get("digest"))) or not 0 < int(d.get("size") or 0) <= SMALL:
            raise images.ImageError(f"{up.host}/{up.repo}: a signature of {d.get('size')} bytes is not read")
        raw = up.get(f"blobs/{d['digest']}", None, lambda r: r.read(SMALL + 1))
        if "sha256:" + hashlib.sha256(raw).hexdigest() != d["digest"]:
            raise images.ImageError(f"{up.host}/{up.repo}: a signature does not match its digest")
        return raw

    def layers(ref: str) -> list[dict]:
        try:
            m = _json(up.get(f"manifests/{ref}", images.MANIFEST_TYPES[0], lambda r: r.read(SMALL)))
        except images.ImageError as e:
            if _no_such(e):
                return []
            raise
        return [x for x in m.get("layers") or [] if isinstance(x, dict)][:MOST]

    for ref in _referrers(up, digest):
        for x in layers(ref):
            env = _json(blob(x)).get("dsseEnvelope") or {}
            if env.get("payloadType") == imagetrust.STATEMENT:
                out += [{"form": "bundle", "body": str(env.get("payload")), "sig": str(s.get("sig"))} for s in env.get("signatures") or [] if isinstance(s, dict)]
    for x in layers(digest.replace(":", "-") + ".sig"):
        sig = (x.get("annotations") or {}).get(SIMPLE)
        if sig:
            out.append({"form": "simple", "body": base64.b64encode(blob(x)).decode(), "sig": str(sig)})
    return out[:2 * MOST]


def look(ctx, info: dict, up=None, keys: Path | None = None) -> dict:
    """Where an image comes from, with its signatures where a rule asks for one: what imagetrust.keep writes down. `info` is what images.resolve answered.
    SignError when the rules do not let it in, which is said before it is copied."""
    of = imagetrust.rules(ctx.policy)
    rec = {"origin": imagetrust.origin(info["host"], info["repo"]), "ref": info["ref"], "digest": info["digest"], "index": info.get("index"),
           "index_text": info.get("index_text"), "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "signatures": []}
    if imagetrust.KEY_RE.match(imagetrust.rule(of, rec["origin"])):
        up = up or images.Upstream(info["host"], info["repo"])
        for d in dict.fromkeys(x for x in (info.get("index"), info["digest"]) if x):
            rec["signatures"] += fetch(up, d)
    if why := imagetrust.judge(of, rec, keys):
        raise SignError(f"{info['ref']}: {why}")
    return rec
