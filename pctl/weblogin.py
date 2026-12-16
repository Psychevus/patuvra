"""Bridge sign-in from the public internet: a password and a TOTP code (docs/access.md, "Web sign-in").

It exists for owners who cannot run a WireGuard tunnel beside another VPN (a phone allows one VPN at a
time) and who do not use Cloudflare Access. It is used only on one host name, and only on the tunnel-only
listener: the tunnel connector is the one process that can open that socket, so nothing reaches it except
through Cloudflare, and the origin keeps no open port.

* Two factors, both required, checked on every attempt in the same order whatever fails first:
  - a password, stored as scrypt (N=2^15, r=8, p=1, 16-byte salt);
  - a code from an authenticator app (RFC 6238: HMAC-SHA1, 6 digits, 30 s, one step of clock skew).
    A code is accepted once: a step at or before the last accepted one is refused.
* Both live in one root-only file under /etc/paas/keys, which host checkpoints seal like other keys.
* Failures are counted on tmpfs, per client address (Cloudflare's, the only one that can reach the
  listener) and in total. 5 failures from one address in 15 minutes block it for an hour; 20 in an hour
  from anywhere close web sign-in for an hour. SSH and WireGuard are not affected, and
  `pctl access web unlock` reopens it.
* A session is an ordinary console token marked `web`: refused on every other listener, capped live at
  the configured role, and ended at once by `pctl access web off`.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import time
from pathlib import Path
from urllib.parse import quote
import safefs

STATE = Path(os.environ.get("PAAS_WEBLOGIN_STATE", "/etc/paas/keys/weblogin.json"))
RUNTIME = "weblogin-limits.json"         # under <run>/console: failures, blocks, last accepted step (tmpfs)
HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1}
SCRYPT_MAXMEM = 64 * 1024 * 1024
MIN_PASSWORD = 12
MAX_PASSWORD = 1024
PERIOD, DIGITS, SKEW = 30, 6, 1
PER_CLIENT = (5, 900, 3600)              # failures, within seconds, blocked for seconds
OVERALL = (20, 3600, 3600)
TTL = {"admin": 3600, "deploy": 4 * 3600, "read": 12 * 3600}


class WebLoginError(Exception):
    pass


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode())


# ------------------------------------------------------------------ state
def load(path: Path | None = None) -> dict:
    with contextlib.suppress(OSError, ValueError):
        d = safefs.load_json(path or STATE)
        if isinstance(d, dict):
            return d
    return {}


def save(st: dict, path: Path | None = None) -> None:
    p = path or STATE
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = p.with_name(f".{p.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(st, f, indent=1)
    os.replace(tmp, p)
    if os.geteuid() == 0:             # the broker reads it as its own user: the new file gets its entry (R11-31)
        import brokeraccess
        with contextlib.suppress(OSError):
            brokeraccess.share(p)


def host(st: dict) -> str | None:
    """The web sign-in host while it is on (credentials or not), else None."""
    h = str(st.get("host") or "").lower()
    return h if h and st.get("enabled") else None


def ready(st: dict) -> bool:
    """On, and someone can sign in: an account with a way in (users.py; the owner's password and code from before
    accounts count), or single sign-on that lets the organisation's people join."""
    if not host(st):
        return False
    import users
    db = users.load(legacy=st)
    return users.any_way_in(db) or bool(db["sso"].get("enabled") and db["sso"].get("join_role"))


def configure(st: dict, host_name: str | None = None, role: str | None = None) -> dict:
    st = dict(st)
    if host_name is not None:
        h = host_name.strip().lower()
        if not HOST_RE.match(h):
            raise WebLoginError(f"not a host name: {host_name!r}")
        st["host"] = h
    if role is not None:
        if role not in TTL:
            raise WebLoginError("role must be read, deploy or admin")
        st["role"] = role
    st.setdefault("role", "admin")
    if not st.get("host"):
        raise WebLoginError("set the host first: pctl access web host --host panel.<domain>")
    st["enabled"] = True
    return st


def status(st: dict) -> dict:
    return {"host": st.get("host"), "enabled": bool(st.get("enabled")), "role": st.get("role", "admin"),
            "password": "set" if isinstance(st.get("password"), dict) else "not set",
            "code": "set" if isinstance(st.get("totp"), dict) else "not set",
            "set_up": st.get("set_up"), "session_minutes": TTL.get(st.get("role", "admin"), 3600) // 60}


# ------------------------------------------------------------------ password
def check_password_strength(pw: str) -> str | None:
    if len(pw) < MIN_PASSWORD:
        return f"use at least {MIN_PASSWORD} characters"
    if len(pw) > MAX_PASSWORD:
        return "too long"
    if len(set(pw)) < 5:
        return "use more different characters"
    return None


def hash_password(pw: str) -> dict:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, **SCRYPT, maxmem=SCRYPT_MAXMEM, dklen=32)
    return {"alg": "scrypt", **SCRYPT, "salt": _b64(salt), "hash": _b64(dk)}


def verify_password(rec: dict, pw: str) -> bool:
    try:
        want = _unb64(rec["hash"])
        if rec.get("alg") != "scrypt" or len(pw) > MAX_PASSWORD:
            return False
        got = hashlib.scrypt(pw.encode(), salt=_unb64(rec["salt"]), n=int(rec["n"]), r=int(rec["r"]),
                             p=int(rec["p"]), maxmem=SCRYPT_MAXMEM, dklen=len(want))
    except (KeyError, TypeError, ValueError):
        return False
    return hmac.compare_digest(got, want)


# ------------------------------------------------------------------ TOTP (RFC 6238)
def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret: str) -> bytes:
    s = secret.strip().replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def code_at(secret: str, step: int, digits: int = DIGITS, alg: str = "sha1") -> str:
    mac = hmac.new(_key(secret), struct.pack(">Q", step), alg).digest()
    off = mac[-1] & 0x0F
    n = struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF
    return str(n % 10 ** digits).zfill(digits)


def match_step(secret: str, code: str, now: float, last_step: int = 0) -> int | None:
    """The step the code belongs to (current one, or one step of skew either way), if not used before."""
    code = (code or "").strip().replace(" ", "")
    if not re.fullmatch(rf"\d{{{DIGITS}}}", code):
        return None
    cur, found = int(now // PERIOD), None
    for step in range(cur - SKEW, cur + SKEW + 1):     # every candidate is computed: no early exit
        if hmac.compare_digest(code_at(secret, step), code) and step > last_step:
            found = step
    return found


def otpauth_uri(secret: str, account: str, issuer: str) -> str:
    label = quote(f"{issuer}:{account}", safe=":@")
    return (f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer, safe='')}"
            f"&algorithm=SHA1&digits={DIGITS}&period={PERIOD}")


# ------------------------------------------------------------------ attempts
def _rt_path(run_dir: Path) -> Path:
    return run_dir / "console" / RUNTIME


def _locked(run_dir: Path):
    import fcntl
    p = _rt_path(run_dir)
    safefs.ensure_dir(p.parent, 0o700)     # a descriptor, not the name: the run tree is the broker's too (R11-11)
    lk = os.fdopen(safefs.open_file(p.with_suffix(".lock"), os.O_RDWR | os.O_CREAT, 0o600, {p.parent}), "r+b")
    fcntl.flock(lk, fcntl.LOCK_EX)                 # no link, no FIFO (R9-5)
    return lk


def _rt_load(run_dir: Path, now: float) -> dict:
    rt = {}
    with contextlib.suppress(OSError, ValueError):
        rt = safefs.load_json(_rt_path(run_dir))
    keep = max(PER_CLIENT[1], OVERALL[1])
    return {"fails": [f for f in rt.get("fails", []) if now - f[0] < keep],
            "blocked": {c: t for c, t in (rt.get("blocked") or {}).items() if t > now},
            "closed_until": rt.get("closed_until", 0) if rt.get("closed_until", 0) > now else 0,
            # the last accepted code step per account: a code works once (the owner's was "last_step")
            "steps": {str(k): int(v) for k, v in (rt.get("steps") or {"owner": int(rt.get("last_step", 0))}).items()}}


def _rt_save(run_dir: Path, rt: dict) -> None:
    p = _rt_path(run_dir)
    tmp = p.with_name(f".{p.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(rt, f)
    os.replace(tmp, p)


def guarded(run_dir: Path, client: str, check, now: float | None = None) -> dict:
    """One sign-in attempt of any kind under the failure limits. check(rt) returns {"ok": True, ...} or
    {"ok": False, "error"}; it may record the code step it accepted in rt["steps"]."""
    now = time.time() if now is None else now
    client = (client or "unknown")[:64]
    with _locked(run_dir):
        rt = _rt_load(run_dir, now)
        if rt["closed_until"]:
            return {"ok": False, "closed": True, "retry_after": int(rt["closed_until"] - now),
                    "error": "web sign-in is closed for an hour after too many failures; SSH and WireGuard still work"}
        if client in rt["blocked"]:
            return {"ok": False, "retry_after": int(rt["blocked"][client] - now),
                    "error": "too many failures from this address; try again later"}
        res = check(rt)
        if res.get("ok"):
            _rt_save(run_dir, rt)
            return res
        rt["fails"].append([now, client])
        mine = sum(1 for t, c in rt["fails"] if c == client and now - t < PER_CLIENT[1])
        total = sum(1 for t, _ in rt["fails"] if now - t < OVERALL[1])
        if mine >= PER_CLIENT[0]:
            rt["blocked"][client] = now + PER_CLIENT[2]
        if total >= OVERALL[0]:
            rt["closed_until"] = now + OVERALL[2]
        _rt_save(run_dir, rt)
        return {**res, "ok": False, "failures": {"address": mine, "total": total}}


def attempt(run_dir: Path, st: dict, client: str, password: str, code: str, now: float | None = None) -> dict:
    """The owner's password and code from weblogin.json (before accounts existed)."""
    now = time.time() if now is None else now

    def check(rt):
        pw_ok = verify_password(st.get("password") or {}, password or "")
        step = match_step((st.get("totp") or {}).get("secret", ""), code or "", now, rt["steps"].get("owner", 0)) \
            if st.get("totp") else None
        if pw_ok and step is not None:
            rt["steps"]["owner"] = step
            return {"ok": True}
        return {"ok": False, "error": "wrong password or code"}
    return guarded(run_dir, client, check, now)


def limits(run_dir: Path, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    with _locked(run_dir):
        rt = _rt_load(run_dir, now)
    return {"failures_last_hour": len([f for f in rt["fails"] if now - f[0] < OVERALL[1]]),
            "blocked_addresses": len(rt["blocked"]),
            "closed_for_seconds": int(rt["closed_until"] - now) if rt["closed_until"] else 0}


def unlock(run_dir: Path) -> None:
    with _locked(run_dir):
        rt = _rt_load(run_dir, time.time())
        _rt_save(run_dir, {"fails": [], "blocked": {}, "closed_until": 0, "steps": rt["steps"]})
