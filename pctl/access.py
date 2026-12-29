"""Cloudflare Access verified at the origin (defence in depth for public console hostnames).

Cloudflare Access sits in front of bridge.<domain> and the tunnel enforces it too, but the console
never trusts the network path alone: every request that arrives through Cloudflare must carry a
Cf-Access-Jwt-Assertion that this module verifies itself (RS256 signature against the team's
published certificates, issuer, audience tag, expiry). It fails closed: no certificates, unknown key,
wrong audience, expired token -> rejected. Stdlib has no RSA, so signatures are checked with openssl.
"""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import tempfile
import threading
import time
import urllib.request

TEAM_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}\.cloudflareaccess\.com$")
_lock = threading.Lock()
_certs: dict[str, tuple[float, dict[str, str]]] = {}     # team -> (fetched_at, {kid: public key PEM})


class AccessError(Exception):
    pass


def _b64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _pubkey_from_cert(pem: str) -> str:
    p = subprocess.run(["openssl", "x509", "-pubkey", "-noout"], input=pem.encode(), capture_output=True, timeout=10)
    if p.returncode != 0:
        raise AccessError("unreadable Access certificate")
    return p.stdout.decode()


def fetch_certs(team: str) -> dict[str, str]:
    base = os.environ.get("PAAS_ACCESS_CERTS_URL") or f"https://{team}/cdn-cgi/access/certs"
    req = urllib.request.Request(base, headers={"User-Agent": "paas-access"})
    with urllib.request.urlopen(req, timeout=8) as r:
        data = json.loads(r.read(1_000_000))
    keys = {}
    for c in data.get("public_certs") or []:
        if c.get("kid") and c.get("cert"):
            keys[c["kid"]] = _pubkey_from_cert(c["cert"])
    if not keys:
        raise AccessError("no Access certificates published")
    return keys


def _key(team: str, kid: str, fetch=fetch_certs) -> str:
    with _lock:
        at, keys = _certs.get(team, (0.0, {}))
        if kid not in keys or time.time() - at > 3600:     # keys rotate every ~6 weeks; refresh hourly / on miss
            try:
                keys = fetch(team)
                _certs[team] = (time.time(), keys)
            except Exception as e:
                if kid not in keys:
                    raise AccessError(f"cannot load Access certificates: {type(e).__name__}")
        if kid not in keys:
            raise AccessError("token signed by an unknown key")
        return keys[kid]


def verify(token: str, team: str, aud: str, now: float | None = None, fetch=fetch_certs) -> dict:
    """Return the verified claims (email, sub, exp ...) or raise AccessError."""
    if not TEAM_RE.match(team or "") or not re.fullmatch(r"[0-9a-f]{64}", aud or ""):
        raise AccessError("Access is not configured on this console")
    parts = (token or "").split(".")
    if len(parts) != 3 or len(token) > 8192:
        raise AccessError("malformed Access token")
    try:
        header, claims = json.loads(_b64(parts[0])), json.loads(_b64(parts[1]))
        sig = _b64(parts[2])
    except (ValueError, RecursionError):
        raise AccessError("malformed Access token")
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise AccessError("malformed Access token")
    if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
        raise AccessError("unexpected token algorithm")
    pub = _key(team, header["kid"], fetch)
    with tempfile.NamedTemporaryFile("w", dir="/dev/shm" if os.path.isdir("/dev/shm") else None) as kf, \
            tempfile.NamedTemporaryFile("wb", dir="/dev/shm" if os.path.isdir("/dev/shm") else None) as sf:
        kf.write(pub); kf.flush(); sf.write(sig); sf.flush()
        p = subprocess.run(["openssl", "dgst", "-sha256", "-verify", kf.name, "-signature", sf.name],
                           input=f"{parts[0]}.{parts[1]}".encode(), capture_output=True, timeout=10)
    if p.returncode != 0:
        raise AccessError("bad Access token signature")
    now = now or time.time()
    auds = claims.get("aud") if isinstance(claims.get("aud"), list) else [claims.get("aud")]
    if aud not in auds:
        raise AccessError("Access token for another application")
    if claims.get("iss") != f"https://{team}":
        raise AccessError("Access token from another team")
    if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] < now - 30:
        raise AccessError("Access token expired")
    if isinstance(claims.get("nbf"), (int, float)) and claims["nbf"] > now + 30:
        raise AccessError("Access token not yet valid")
    email = str(claims.get("email") or "").lower()
    if not re.fullmatch(r"[^@\s]{1,64}@[a-z0-9.-]{1,253}", email):
        raise AccessError("Access token without an email identity")
    return {**claims, "email": email}


def role_for(email: str, conf: dict) -> str | None:
    """Origin-side allow-list on top of the Access policy: unknown emails get nothing."""
    email = (email or "").lower()
    for role in ("admin", "deploy", "read"):          # platform.toml: access_admin / access_deploy / access_read
        if email in {e.lower() for e in conf.get(f"access_{role}", [])}:
            return role
    return None
