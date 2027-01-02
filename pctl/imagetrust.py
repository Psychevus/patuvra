"""Whose signature an image from outside needs before this server runs it: [policy.image_signatures] in platform.toml (docs/image-signatures.md).

    [policy.image_signatures]
    "ghcr.io/acme/" = "acme.pub"            # signed with the key in /etc/paas/image-keys/acme.pub (cosign's, ECDSA P-256 or Ed25519)
    "docker.io/library/postgres" = "none"   # runs without a signature
    "*" = "refuse"                          # anything else from outside does not run

The longest name that fits decides. Without the table nothing is asked for, as before. An image counts as from outside wherever it is stored now: where it
came from and what was signed is written down by root while it is fetched (imagesign.look, `keep`), in its ledger, where Bridge cannot write. It holds the signatures
themselves, so each deploy checks them again with the key of today and without the network; a key that is taken away refuses what it had signed.
What this server built itself, what CI delivered to it (GitHub says which image that is, intake.py) and the ready-made apps (reviewed digests) are not asked.

Both forms that cosign writes count: the bundle of 3.x (an in-toto statement in a DSSE envelope) and the text that 2.x signs. Only signatures by a key: who signed "keyless" would have to be asked of an outside service at every deploy.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

import rootledger
import safefs
import signatures

KEYS = Path("/etc/paas/image-keys")
NONE, REFUSE, REST = "none", "refuse", "*"
KEY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.pub\Z")
NAME_RE = re.compile(r"[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?/[a-z0-9._/-]*\Z")
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}\Z")
P256 = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")     # a SubjectPublicKeyInfo up to the point
ED25519 = bytes.fromhex("302a300506032b6570032100")
STATEMENT = "application/vnd.in-toto+json"
SIGNED = "https://sigstore.dev/cosign/sign/v1"         # the predicate of a signature; another one is a report about the image (an SBOM, a scan)
LOCAL = "127.0.0.1:5000/"
HUB = ("docker.io", "index.docker.io", "registry-1.docker.io")      # the first is the name in the rules
ORIGINS = "image-origins"                              # in root's ledger: one file for each image that came from outside
RECORD_MAX = 16 << 20


class SignError(Exception):
    """The rules or a key cannot be read. Nothing they could have been about is let in."""


class Key(NamedTuple):
    kind: str
    raw: bytes                   # x || y, or the Ed25519 key
    name: str


# ------------------------------------------------------------------------------------------------ the rules
def rules(policy: dict) -> dict[str, str]:
    got = policy.get("image_signatures") or {}
    if not isinstance(got, dict):
        raise SignError("[policy.image_signatures] in platform.toml is not a table")
    for name, what in got.items():
        if name != REST and not NAME_RE.match(name):
            raise SignError(f"[policy.image_signatures]: {name!r} names no registry and repository (ghcr.io/acme/, docker.io/library/postgres, or *)")
        if name.partition("/")[0] in HUB[1:]:
            raise SignError(f"[policy.image_signatures]: {name!r} fits no image: Docker Hub is {HUB[0]} here")
        if what not in (NONE, REFUSE) and not (isinstance(what, str) and KEY_RE.match(what)):
            raise SignError(f"[policy.image_signatures]: {name} = {what!r} is neither \"none\", \"refuse\" nor a file in {KEYS} (NAME.pub)")
    return got


def rule(of: dict[str, str], origin: str) -> str:
    """What the longest name that fits says. A name without a slash at its end is that repository only: ghcr.io/acme/app is not ghcr.io/acme/app-of-another."""
    fits = [n for n in of if n != REST and (origin == n or n.endswith("/") and origin.startswith(n))]
    return of[max(fits, key=len)] if fits else of.get(REST, NONE)


def origin(host: str, repo: str) -> str:
    return f"{host}/{repo}"


def named(name: str) -> str:
    """The registry and repository that an image's name means, as images.parse_ref reads it: Docker Hub has several names and short ones, and a tag may stand
    beside the digest. With the tag left in, a rule for exactly this repository did not fit it, and it ran unasked (R15-90)."""
    before, slash, last = name.rpartition("/")
    name = before + slash + last.partition(":")[0]
    first, _, rest = name.partition("/")
    host, path = (first.lower(), rest) if rest and ("." in first or ":" in first or first == "localhost") else (HUB[0], name)
    if host in HUB:
        host, path = HUB[0], path if "/" in path else f"library/{path}"
    return f"{host}/{path}"


def load_key(name: str, where: Path | None = None) -> Key:
    f = (where or KEYS) / name
    try:
        text = safefs.read_text(f, limit=16384)
    except (OSError, ValueError) as e:
        raise SignError(f"the key {f} cannot be read ({getattr(e, 'strerror', None) or e})") from e
    m = re.fullmatch(r"\s*-----BEGIN PUBLIC KEY-----([A-Za-z0-9+/=\s]+)-----END PUBLIC KEY-----\s*", text)
    try:
        der = base64.b64decode("".join(m[1].split()), validate=True) if m else b""
    except binascii.Error:
        der = b""
    for kind, head, size in (("p256", P256, 64), ("ed25519", ED25519, 32)):
        if der.startswith(head) and len(der) == len(head) + size:
            return Key(kind, der[len(head):], name)
    raise SignError(f"{f} is no public key this server can check with (cosign public-key; ECDSA P-256 or Ed25519)")


# -------------------------------------------------------------------------------------------- one signature
@lru_cache(maxsize=256)                                 # 15 ms each, and one pass of reconcile asks several times about the same image
def _by(key: Key, message: bytes, sig: bytes) -> bool:
    if key.kind == "p256":
        return signatures.es256_verify(key.raw[:32], key.raw[32:], message, sig)
    return signatures.ed25519ph_verify(key.raw, message, sig) or signatures.ed25519_verify(key.raw, message, sig)


def _json(raw: bytes) -> dict:
    try:
        d = json.loads(raw)
    except (ValueError, RecursionError):
        return {}
    return d if isinstance(d, dict) else {}


def signed(key: Key, one: dict) -> set[str]:
    """The digests for which this is the key's signature; empty when it is not. The text is read only after its signature holds."""
    try:
        body, sig = base64.b64decode(one["body"], validate=True), base64.b64decode(one["sig"], validate=True)
        form = one["form"]
    except (KeyError, TypeError, ValueError):
        return set()
    if form == "simple":
        if not _by(key, body, sig):
            return set()
        said = [((_json(body).get("critical") or {}).get("image") or {}).get("docker-manifest-digest")]
    elif form == "bundle":
        kind = STATEMENT.encode()
        if not _by(key, b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(body), body), sig):
            return set()
        st = _json(body)
        subjects = st.get("subject") if st.get("predicateType") == SIGNED and isinstance(st.get("subject"), list) else []
        said = ["sha256:" + str((s.get("digest") or {}).get("sha256")) for s in subjects if isinstance(s, dict)]
    else:
        return set()
    return {d for d in said if isinstance(d, str) and DIGEST_RE.match(d)}


def names(record: dict) -> set[str]:
    """The digests a signature may be about: the image's own, and the one of the list of images it stands in, when that list really names it."""
    out = {record["digest"]}
    index = record.get("index_text")
    if index and record.get("index") == "sha256:" + hashlib.sha256(index.encode()).hexdigest() and \
            record["digest"] in {m.get("digest") for m in _json(index.encode()).get("manifests") or [] if isinstance(m, dict)}:
        out.add(record["index"])
    return out


def judge(of: dict[str, str], record: dict, keys: Path | None = None) -> str | None:
    """Why an image that came from outside does not run here; None when it may."""
    what = rule(of, record["origin"])
    if what == NONE:
        return None
    if what == REFUSE:
        return f"came from {record['origin']}, and [policy.image_signatures] refuses what comes from there"
    key = load_key(what, keys)
    have = record.get("signatures") or []
    if any(signed(key, s) & names(record) for s in have if isinstance(s, dict)):
        return None
    return f"came from {record['origin']} without a signature by {what}" + \
        (f" ({len(have)} by others, or about another image)" if have else "") + ", which [policy.image_signatures] asks for"


# ------------------------------------------------------------------------------------------- root's record
def _file(ctx, digest: str) -> Path:
    return rootledger.mirror_dir(ctx) / ORIGINS / f"{digest.split(':')[1]}.json"


def keep(ctx, rec: dict, local: str) -> None:
    """`local` is the digest the image has here: Docker may pack the layers of one it pulled anew, and then it is another than its registry's."""
    f = _file(ctx, local)
    rootledger.make_ledger(ctx, f.parent.name)
    others = [r for r in records(ctx, local) if r["origin"] != rec["origin"]]          # the same bytes under another name count under either
    safefs.write_atomic(f, json.dumps({"origins": [*others[-3:], rec]}, indent=1, sort_keys=True), (), mode=0o600)


def from_a_copy(ctx, folder: Path) -> None:
    """On a standby that takes over: what its primary knew of the images, which are here under the same digests."""
    for f in sorted(folder.glob("*.json")) if folder.is_dir() else ():
        if DIGEST_RE.match(f"sha256:{f.stem}") and not f.is_symlink():
            safefs.write_atomic(rootledger.make_ledger(ctx, ORIGINS) / f.name, safefs.read_bytes(f, limit=RECORD_MAX), (), mode=0o600)


def forget(ctx, removed: list[str], kept: list[str]) -> None:
    """What the collector removed (REPOSITORY@DIGEST) needs no record any more."""
    for d in {x.partition("@")[2] for x in removed} - {x.partition("@")[2] for x in kept}:
        if DIGEST_RE.match(d):
            _file(ctx, d).unlink(missing_ok=True)


def records(ctx, digest: str) -> list[dict]:
    """What root wrote down about the image with this digest here; empty for one that was not fetched from outside, or before 0.28."""
    try:
        got = safefs.load_json(_file(ctx, digest), limit=RECORD_MAX)
    except FileNotFoundError:
        return []
    except ValueError as e:
        raise SignError(f"{_file(ctx, digest)} cannot be read ({e})") from e
    rows = got.get("origins") if isinstance(got, dict) else None
    if not isinstance(rows, list) or not all(isinstance(r, dict) and isinstance(r.get("origin"), str) and DIGEST_RE.match(str(r.get("digest"))) for r in rows):
        raise SignError(f"{_file(ctx, digest)} does not hold what it should")
    return rows


# --------------------------------------------------------------------------------------------- at a deploy
def why_not(ctx, app: str, image: str, keys: Path | None = None) -> str | None:
    """Why this image of a release may not run here; None when it may, or when there is no rule. Root's answer: Bridge cannot read the records, and says
    nothing about them (what it shows of a release is a preview; root checks it before it starts anything)."""
    try:
        of = rules(ctx.policy)
        if not of or not rootledger.writes_mirror():
            return None
        name, _, digest = image.partition("@")
        if not DIGEST_RE.match(digest):
            return None                                                    # said already: it has to be pinned
        if got := records(ctx, digest):
            why = [judge(of, r, keys) for r in got]
            return None if None in why else why[-1]
        if name.startswith(LOCAL) and not name.startswith(LOCAL + "import/"):
            return None                                                    # built here, delivered by CI, or a ready-made app
        if name.startswith(LOCAL):
            return None if set(of.values()) == {NONE} else \
                f"was brought in before this server wrote down where images come from: pctl image-signatures --fetch {app}"
        there = named(name)
        said = judge(of, {"origin": there, "digest": digest}, keys)
        return said and (said if rule(of, there) == REFUSE else f"{said}: pctl image-signatures --fetch {app} asks its registry")
    except (SignError, OSError) as e:
        return f"whether it is signed cannot be told: {e}"
