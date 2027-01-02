"""Keys for programs that use the API (docs/api-v1.md): made by an admin with `pctl api-key`, shown once, kept as a hash. A key opens `/api/v1` and nothing else of
Bridge: no page, no session, no person's account, no integration. It ends by itself after its days, and at once when it is revoked.

Root writes the list and Bridge's broker reads it. What changes an app's files brings the key itself to root (`admin`), which looks again: whoever holds the
broker, but no admin's key, commits nothing."""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import secrets
import time

import appscope
import redaction
import safefs

PREFIX = "pva_"
DAYS = (1, 366)
MOST = 100
USED = "api-used"                      # the broker's: an empty file for each key, whose time says when it was used last
SEEN_EVERY = 3600
RANK = {"read": 1, "deploy": 2, "admin": 3}


class BadKey(ValueError):
    pass


def _file(ctx):
    return ctx.state / "api" / "keys.json"


def _hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def _load(ctx) -> dict:
    with contextlib.suppress(FileNotFoundError):
        d = safefs.load_json(_file(ctx))
        if isinstance(d, dict):
            return d
    return {}


@contextlib.contextmanager
def _store(p, ctx):
    p.ensure_dir(_file(ctx).parent, 0o700)
    with p.flocked(_file(ctx).with_suffix(".lock")):
        d = _load(ctx)
        before = json.dumps(d, sort_keys=True)
        yield d
        if json.dumps(d, sort_keys=True) != before:
            p.write_atomic(_file(ctx), json.dumps(d, indent=1), mode=0o600)


def add(p, ctx, name: str, role: str, apps: list[str], days: int, who: str) -> dict:
    name = " ".join("".join(c for c in name if c.isprintable()).split())[:60]
    if not name:
        raise BadKey("a key needs a name: what uses it")
    if role not in RANK:
        raise BadKey("role must be read, deploy or admin")
    if not DAYS[0] <= days <= DAYS[1]:
        raise BadKey(f"days must be {DAYS[0]} to {DAYS[1]}")
    try:
        scope = appscope.normalize({a: role for a in apps}, role)
    except appscope.ScopeError as e:
        raise BadKey(str(e)) from e
    key, kid, now = PREFIX + redaction.token(32), secrets.token_hex(5), int(time.time())
    with _store(p, ctx) as d:
        for k in [k for k, v in d.items() if v.get("exp", 0) < now - 30 * 86400]:           # seen as ended for a month
            del d[k]
        if len(d) >= MOST:
            raise BadKey("too many keys: revoke some first")
        d[kid] = {"name": name, "role": role, "apps": scope, "hash": _hash(key), "created": now, "exp": now + days * 86400, "by": who}
    ctx.event("api.key_added", key=kid, name=name, role=role, apps=sorted(scope), days=days, by=who)
    return {"id": kid, "key": key, "name": name, "role": role, "apps": scope, "expires": now + days * 86400, "shown_once": True}


def _used(ctx, kid: str) -> int | None:
    try:
        return int((ctx.state / USED / kid).lstat().st_mtime)
    except OSError:
        return None


def listed(ctx) -> list[dict]:
    now = time.time()
    return [{"id": k, **{f: v.get(f) for f in ("name", "role", "apps", "created", "exp", "by")}, "last_used": _used(ctx, k), "ended": v.get("exp", 0) < now}
            for k, v in sorted(_load(ctx).items(), key=lambda x: x[1].get("created", 0))]


def revoke(p, ctx, kid: str, who: str) -> int:
    with _store(p, ctx) as d:
        gone = [k for k in list(d) if kid in ("all", k)]
        for k in gone:
            del d[k]
    for k in gone:
        (ctx.state / USED / k).unlink(missing_ok=True)
        ctx.event("api.key_revoked", key=k, by=who)
    return len(gone)


def find(ctx, key: str) -> tuple[str, dict] | None:
    """(its id, what it is) of a key that counts now."""
    try:
        keys = _load(ctx)
    except (OSError, ValueError):                 # nobody can say which keys count: none does
        return None
    now, want = time.time(), _hash(key)
    return next(((kid, v) for kid, v in keys.items() if hmac.compare_digest(str(v.get("hash")), want) and v.get("exp", 0) > now and v.get("role") in RANK), None)


def session(ctx, key: str, cap: str | None = None) -> dict | None:
    """Who this key is, as Bridge's sessions are described; never more than `cap`, the most that the listener it came through allows."""
    if not (found := find(ctx, key)):
        return None
    kid, v = found
    if (_used(ctx, kid) or 0) < time.time() - SEEN_EVERY:
        with contextlib.suppress(OSError):                             # no more than a help for the owner
            (ctx.state / USED / kid).touch(mode=0o600)
    role = v["role"] if not cap or RANK[v["role"]] <= RANK[cap] else cap
    return {"id": f"key-{kid}", "role": role, "exp": v["exp"], "api": True, **({"apps": v["apps"]} if v.get("apps") else {})}


def admin(ctx, key: str) -> str:
    """Root's own look at the key behind a request that the broker passed on: its name for the commit, or BadKey."""
    found = find(ctx, key)
    if not found or found[1]["role"] != "admin" or found[1].get("apps"):
        raise BadKey("this needs a valid API key with the admin role")
    return found[1]["name"]
