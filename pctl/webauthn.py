"""Passkeys (Web Authentication Level 3) for Bridge sign-in, with the standard library.

What this checks, as the relying party (WebAuthn L3, sections 7.1 and 7.2):

* registration: the client data says webauthn.create, carries the challenge this server issued (once, for five
  minutes) and the exact Bridge origin, not cross-origin; the authenticator data is for this host (SHA-256 of the
  RP ID), the person was present and verified (a PIN, a fingerprint, a face), a credential is attached, and its
  public key is ES256 (P-256), EdDSA (Ed25519) or RS256 (2048 bits or more). Attestation is not requested ("none"):
  any passkey provider may be used, and nothing about the device is kept beyond its AAGUID.
* sign-in: the same for webauthn.get, the credential is one this server registered, the signature over
  authenticatorData || SHA-256(clientDataJSON) verifies with its key, and a signature counter that went backwards
  (a cloned authenticator) is refused.

Challenges live on tmpfs (run/console/webauthn.json) and are consumed on first use.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
from pathlib import Path

from signatures import SignatureError, b64u, es256_verify, ed25519_verify, rs256_verify, unb64u
import redaction
import safefs

CHALLENGE_TTL = 300
PER_CLIENT = 20                      # unfinished ceremonies of one address
ALGS = {-7: "ES256", -8: "EdDSA", -257: "RS256"}
UP, UV, BE, BS, AT, ED = 0x01, 0x04, 0x08, 0x10, 0x40, 0x80
MAX_CREDENTIAL_ID = 1023


class WebAuthnError(Exception):
    pass


# ------------------------------------------------------------------------------------------------- CBOR
def cbor_decode(data: bytes, i: int = 0, depth: int = 0):
    """One CBOR data item (RFC 8949) at data[i:], definite lengths only: (value, next index)."""
    if depth > 16 or i >= len(data):
        raise WebAuthnError("malformed CBOR")
    ib = data[i]
    major, info = ib >> 5, ib & 0x1F
    i += 1
    if info < 24:
        arg = info
    elif info in (24, 25, 26, 27):
        n = 1 << (info - 24)
        if i + n > len(data):
            raise WebAuthnError("malformed CBOR")
        arg = int.from_bytes(data[i:i + n], "big")
        i += n
    else:
        raise WebAuthnError("indefinite or reserved CBOR length")
    if major == 0:
        return arg, i
    if major == 1:
        return -1 - arg, i
    if major in (2, 3):
        if i + arg > len(data):
            raise WebAuthnError("malformed CBOR")
        raw = data[i:i + arg]
        try:
            return (raw if major == 2 else raw.decode("utf-8")), i + arg
        except UnicodeDecodeError as e:
            raise WebAuthnError("malformed CBOR text") from e
    if major == 4:
        if arg > 1024:
            raise WebAuthnError("CBOR array too long")
        out = []
        for _ in range(arg):
            v, i = cbor_decode(data, i, depth + 1)
            out.append(v)
        return out, i
    if major == 5:
        if arg > 256:
            raise WebAuthnError("CBOR map too long")
        out = {}
        for _ in range(arg):
            k, i = cbor_decode(data, i, depth + 1)
            if isinstance(k, (list, dict)) or k in out:
                raise WebAuthnError("bad CBOR map key")
            out[k], i = cbor_decode(data, i, depth + 1)
        return out, i
    if major == 7 and info in (20, 21, 22):
        return {20: False, 21: True, 22: None}[info], i
    raise WebAuthnError("unsupported CBOR item")


def cbor_one(data: bytes):
    v, i = cbor_decode(data)
    if i != len(data):
        raise WebAuthnError("trailing bytes after CBOR")
    return v


# ------------------------------------------------------------------------------------------------ COSE keys
def cose_alg(key: dict) -> str:
    """The algorithm of a COSE_Key (RFC 9053), checked for the fields it needs."""
    alg, kty = key.get(3), key.get(1)
    if alg == -7 and kty == 2 and key.get(-1) == 1 and len(key.get(-2) or b"") == 32 and len(key.get(-3) or b"") == 32:
        return "ES256"
    if alg == -8 and kty == 1 and key.get(-1) == 6 and len(key.get(-2) or b"") == 32:
        return "EdDSA"
    if alg == -257 and kty == 3 and isinstance(key.get(-1), bytes) and isinstance(key.get(-2), bytes) \
            and int.from_bytes(key[-1], "big").bit_length() >= 2048:
        return "RS256"
    raise WebAuthnError("this passkey uses a key type this server does not accept (ES256, EdDSA or RS256)")


def cose_verify(key: dict, msg: bytes, sig: bytes) -> bool:
    alg = cose_alg(key)
    if alg == "ES256":
        return es256_verify(key[-2], key[-3], msg, sig)
    if alg == "EdDSA":
        return ed25519_verify(key[-2], msg, sig)
    return rs256_verify(int.from_bytes(key[-1], "big"), int.from_bytes(key[-2], "big"), msg, sig)


# ------------------------------------------------------------------------------------------------ challenges
def _store(run_dir: Path) -> Path:
    return run_dir / "console" / "webauthn.json"


def _locked(run_dir: Path):
    import fcntl
    p = _store(run_dir)
    safefs.ensure_dir(p.parent, 0o700)     # a descriptor, not the name: the run tree is the broker's too
    lk = os.fdopen(safefs.open_file(p.with_suffix(".lock"), os.O_RDWR | os.O_CREAT, 0o600, {p.parent}), "r+b")
    fcntl.flock(lk, fcntl.LOCK_EX)                 # no link, no FIFO
    return lk


def _load(run_dir: Path, now: float) -> dict:
    with contextlib.suppress(OSError, ValueError):
        d = safefs.load_json(_store(run_dir))
        return {k: v for k, v in d.items() if v.get("exp", 0) > now}
    return {}


def _save(run_dir: Path, d: dict) -> None:
    p = _store(run_dir)
    tmp = p.with_name(f".{p.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.replace(tmp, p)


def new_challenge(run_dir: Path, purpose: str, bound: dict | None = None, now: float | None = None, client: str = "") -> tuple[str, str]:
    """A fresh challenge for one ceremony: (its id, the challenge). `bound` is what it may be used for. `client`: the address
    that began it, when anybody can: it holds PER_CLIENT at most, or a few hundred requests would push out everybody
    else's while they look for their finger."""
    now = time.time() if now is None else now
    cid, ch = redaction.token(16), redaction.token()
    with _locked(run_dir):
        d = _load(run_dir, now)
        oldest = sorted(d, key=lambda k: d[k]["exp"])
        mine = [k for k in oldest if client and d[k].get("client") == client]
        for k in mine[:max(0, len(mine) - PER_CLIENT + 1)]:
            d.pop(k)
        for k in [k for k in oldest if k in d][:max(0, len(d) - 500)]:        # from hundreds of addresses at once
            d.pop(k)
        d[cid] = {"challenge": ch, "purpose": purpose, "exp": now + CHALLENGE_TTL, **({"bound": bound} if bound else {}),
                  **({"client": client} if client else {})}
        _save(run_dir, d)
    return cid, ch


def take_challenge(run_dir: Path, cid: str, purpose: str, now: float | None = None) -> dict:
    """Consume a challenge: it works once, for its own purpose, within five minutes."""
    now = time.time() if now is None else now
    with _locked(run_dir):
        d = _load(run_dir, now)
        rec = d.pop(str(cid or ""), None)
        _save(run_dir, d)
    if not rec or rec.get("purpose") != purpose:
        raise WebAuthnError("this sign-in took longer than five minutes, or its answer was used before: start it again" if purpose == "sso"
                            else "this passkey request has expired: try again")
    return rec


# ------------------------------------------------------------------------------------------------ options
def creation_options(rp_id: str, rp_name: str, user_handle: bytes, user_name: str, display: str, challenge: str,
                     exclude: list[str]) -> dict:
    """PublicKeyCredentialCreationOptions, binary fields as base64url (the page converts them)."""
    return {"rp": {"id": rp_id, "name": rp_name},
            "user": {"id": b64u(user_handle), "name": user_name, "displayName": display},
            "challenge": challenge, "timeout": CHALLENGE_TTL * 1000,
            "pubKeyCredParams": [{"type": "public-key", "alg": a} for a in (-8, -7, -257)],
            "authenticatorSelection": {"residentKey": "required", "requireResidentKey": True,
                                       "userVerification": "required"},
            "attestation": "none", "hints": ["client-device", "security-key", "hybrid"],
            "excludeCredentials": [{"type": "public-key", "id": redaction.ours(c)} for c in exclude]}


def request_options(rp_id: str, challenge: str, allow: list[str] | None = None) -> dict:
    return {"rpId": rp_id, "challenge": challenge, "timeout": CHALLENGE_TTL * 1000, "userVerification": "required",
            **({"allowCredentials": [{"type": "public-key", "id": redaction.ours(c)} for c in allow]} if allow else {})}


# ------------------------------------------------------------------------------------------------ checks
def _client_data(raw_b64: str, kind: str, challenge: str, origin: str) -> bytes:
    raw = unb64u(raw_b64)
    if len(raw) > 4096:
        raise WebAuthnError("client data too large")
    try:
        cd = json.loads(raw)
    except (ValueError, RecursionError) as e:
        raise WebAuthnError("unreadable client data") from e
    if not isinstance(cd, dict) or cd.get("type") != kind:
        raise WebAuthnError("wrong ceremony")
    if not hmac.compare_digest(str(cd.get("challenge", "")).encode(), challenge.encode()):
        raise WebAuthnError("the passkey answered another request")
    if cd.get("origin") != origin:
        raise WebAuthnError("the passkey was used on another site")
    if cd.get("crossOrigin") is True or "topOrigin" in cd:
        raise WebAuthnError("passkeys are not accepted inside another site's frame")
    return raw


def _auth_data(ad: bytes, rp_id: str) -> dict:
    if len(ad) < 37:
        raise WebAuthnError("authenticator data too short")
    if not hmac.compare_digest(ad[:32], hashlib.sha256(rp_id.encode()).digest()):
        raise WebAuthnError("the passkey belongs to another site")
    flags, count = ad[32], struct.unpack(">I", ad[33:37])[0]
    if not flags & UP:
        raise WebAuthnError("the person was not present")
    if not flags & UV:
        raise WebAuthnError("the passkey did not verify the person (PIN, fingerprint or face)")
    if flags & BS and not flags & BE:
        raise WebAuthnError("inconsistent authenticator flags")
    out = {"flags": flags, "sign_count": count, "backed_up": bool(flags & BS), "backup_eligible": bool(flags & BE)}
    i = 37
    if flags & AT:
        if len(ad) < i + 18:
            raise WebAuthnError("attested credential data too short")
        out["aaguid"] = ad[i:i + 16].hex()
        n = struct.unpack(">H", ad[i + 16:i + 18])[0]
        i += 18
        if not 16 <= n <= MAX_CREDENTIAL_ID or len(ad) < i + n:
            raise WebAuthnError("bad credential id")
        out["credential_id"] = ad[i:i + n]
        i += n
        key, j = cbor_decode(ad, i)
        if not isinstance(key, dict):
            raise WebAuthnError("bad credential public key")
        out["key"], out["key_raw"] = key, ad[i:j]
        i = j
    if flags & ED:
        _, i = cbor_decode(ad, i)
    if i != len(ad):
        raise WebAuthnError("trailing bytes in authenticator data")
    return out


def verify_registration(cred: dict, *, rp_id: str, origin: str, challenge: str) -> dict:
    """A new passkey from navigator.credentials.create(): what to keep about it."""
    try:
        resp = cred["response"]
        _client_data(resp["clientDataJSON"], "webauthn.create", challenge, origin)
        att = cbor_one(unb64u(resp["attestationObject"]))
    except (KeyError, TypeError, SignatureError) as e:
        raise WebAuthnError("malformed passkey answer") from e
    if not isinstance(att, dict) or not isinstance(att.get("authData"), bytes) or not isinstance(att.get("fmt"), str):
        raise WebAuthnError("malformed attestation")
    ad = _auth_data(att["authData"], rp_id)
    if "credential_id" not in ad:
        raise WebAuthnError("no credential in the answer")
    alg = cose_alg(ad["key"])
    if cred.get("id") and cred["id"] != b64u(ad["credential_id"]):
        raise WebAuthnError("credential id mismatch")
    return {"id": b64u(ad["credential_id"]), "alg": alg, "key": b64u(ad["key_raw"]), "sign_count": ad["sign_count"],
            "aaguid": ad["aaguid"], "backed_up": ad["backed_up"], "backup_eligible": ad["backup_eligible"],
            "transports": [t for t in (resp.get("transports") or []) if isinstance(t, str)][:8]}


def verify_assertion(cred: dict, stored: dict, *, rp_id: str, origin: str, challenge: str) -> dict:
    """A sign-in with a registered passkey: the new counter and backup state, or WebAuthnError."""
    try:
        resp = cred["response"]
        if cred.get("id") != stored["id"]:
            raise WebAuthnError("another passkey answered")
        raw_cd = _client_data(resp["clientDataJSON"], "webauthn.get", challenge, origin)
        ad_raw = unb64u(resp["authenticatorData"])
        sig = unb64u(resp["signature"])
    except (KeyError, TypeError, SignatureError) as e:
        raise WebAuthnError("malformed passkey answer") from e
    ad = _auth_data(ad_raw, rp_id)
    key = cbor_one(unb64u(stored["key"]))
    if not cose_verify(key, ad_raw + hashlib.sha256(raw_cd).digest(), sig):
        raise WebAuthnError("the passkey's signature does not verify")
    old, new = int(stored.get("sign_count") or 0), ad["sign_count"]
    if (old or new) and new <= old:
        raise WebAuthnError("this passkey's counter went backwards: it may have been copied")
    return {"sign_count": new, "backed_up": ad["backed_up"]}


def user_handle_of(cred: dict) -> bytes | None:
    with contextlib.suppress(KeyError, TypeError, SignatureError):
        h = cred["response"].get("userHandle")
        return unb64u(h) if h else None
    return None
