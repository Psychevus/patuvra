"""People who sign in to Bridge on its web sign-in host: accounts, roles, invitations, passkeys and single sign-on
(docs/team.md).

* An account is an email address with a role (read, deploy or admin) and one or more ways to sign in: a passkey,
  a password with a code from an authenticator app (both, always), or the organisation's single sign-on.
* Nobody signs up. An admin invites an address; the link works once, for a few days, and the person chooses how
  they sign in when they open it. A reset works the same way: the old ways to sign in stop at once and a new link
  lets the person set new ones.
* The role is checked again on every request, capped by the web sign-in host's role, so lowering a role, disabling
  or removing an account takes effect at the next click; disabling and removing also end the person's sessions.
* There is always at least one active admin.
* Everything lives in one root-only file under /etc/paas/keys, sealed by host checkpoints like other keys.
  Passwords are scrypt hashes; invitation links are kept only as SHA-256 hashes.

The owner set up with `pctl access web setup` before accounts existed becomes the account "owner" with the same
password and code; nothing changes for them.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path

import redaction
import weblogin as wl
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees

STATE = Path(os.environ.get("PAAS_USERS_STATE", "/etc/paas/keys/users/users.json"))
ROLES = ("read", "deploy", "admin")
RANK = {r: i for i, r in enumerate(ROLES, 1)}
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}"
                      r"[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")
INVITE_DAYS, MAX_INVITE_DAYS = 3, 14
MAX_USERS, MAX_PASSKEYS = 200, 10
OWNER = "owner"
FOR_ORGS = "org_invites"       # where the file keeps invitations to an organization: a release that knows none would make an account that sees every app of one (R15-86)


class UserError(Exception):
    pass


def _now() -> float:
    return time.time()


def _hash(token: str) -> str:
    return hashlib.sha256(str(token or "").encode()).hexdigest()


def norm_email(email: str) -> str:
    e = str(email or "").strip()
    if not EMAIL_RE.match(e):
        raise UserError(f"{email!r} is not an email address")
    local, _, domain = e.rpartition("@")
    return f"{local}@{domain.lower()}"


def _same_email(a: str | None, b: str | None) -> bool:
    return bool(a and b) and a.casefold() == b.casefold()


def norm_role(role: str) -> str:
    if role not in ROLES:
        raise UserError("the role is read, deploy or admin")
    return role


def norm_name(name: str | None) -> str:
    n = re.sub(r"\s+", " ", str(name or "")).strip()
    if len(n) > 80 or any(ord(c) < 32 for c in n):
        raise UserError("a name is up to 80 characters")
    return n


# --------------------------------------------------------------------------------------------- the file
def _legacy_owner(legacy: dict | None) -> dict | None:
    """The owner of a web sign-in set up before accounts existed (weblogin.json)."""
    if not legacy or not isinstance(legacy.get("password"), dict) or not isinstance(legacy.get("totp"), dict):
        return None
    if not legacy["password"] or not legacy["totp"].get("secret"):
        return None
    return {"id": OWNER, "email": None, "name": "Owner", "role": "admin", "status": "active",
            "created": legacy.get("set_up"), "by": legacy.get("by"), "handle": None,
            "password": legacy["password"], "totp": {"secret": legacy["totp"]["secret"]}, "passkeys": []}


def load(path: Path | None = None, legacy: dict | None = None) -> dict:
    """Everybody who may sign in. A list that cannot be read lets nobody in: not the owner of before accounts either, whose
    password may have been changed since."""
    try:
        db = safefs.record(path or STATE)
    except (OSError, ValueError):
        db = {}
    return _filled(db, legacy)


def unreadable(path: Path | None = None) -> str:
    """Why the list of accounts cannot be read now; "" when it can be, or when there is none yet."""
    try:
        safefs.record(path or STATE)
    except (OSError, ValueError) as e:
        return str(e)
    return ""


def _filled(db: dict | None, legacy: dict | None) -> dict:
    if db and FOR_ORGS in db:
        db["invites"] = {**(db.get("invites") or {}), **(db.pop(FOR_ORGS) or {})}
    if db is None:
        owner = _legacy_owner(legacy)
        db = {"users": {OWNER: owner} if owner else {}}
    db.setdefault("users", {})
    db.setdefault("invites", {})
    db.setdefault("sso", {})
    return db


def save(db: dict, path: Path | None = None) -> None:
    p = path or STATE
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    apart = {h: i for h, i in (db.get("invites") or {}).items() if i.get("org")}
    if apart:
        db = {**db, "invites": {h: i for h, i in db["invites"].items() if h not in apart}, FOR_ORGS: apart}
    safefs.replace_in_dir(p, json.dumps(db, indent=1))


@contextlib.contextmanager
def edit(path: Path | None = None, legacy: dict | None = None):
    """Load, change and save under one lock (the console's threads and the CLI may write at once)."""
    p = path or STATE
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # the broker writes this directory: no link, no FIFO (R11-4), and one that root made opens for the broker too
    with safefs.dir_lock(p.with_name(f".{p.name}.lock")):
        db = _filled(safefs.record(p), legacy)       # damaged: an error, not an empty list written over everybody
        _expire(db)
        yield db
        save(db, p)


def _expire(db: dict) -> None:
    now = _now()
    db["invites"] = {k: v for k, v in db["invites"].items() if v.get("exp", 0) > now}


# ------------------------------------------------------------------------------------------------ views
def find(db: dict, ident: str) -> dict | None:
    ident = str(ident or "").strip()
    if not ident:
        return None
    u = db["users"].get(ident)
    if u:
        return u
    return next((u for u in db["users"].values() if _same_email(u.get("email"), ident)), None)


def ways(u: dict) -> list[str]:
    out = []
    if u.get("passkeys"):
        out.append("passkey")
    if u.get("password") and u.get("totp"):
        out.append("password")
    if u.get("sso"):
        out.append("sso")
    return out


def public(u: dict) -> dict:
    """What Bridge shows about an account: never a hash, a secret or a key."""
    return {"id": u["id"], "email": u.get("email"), "name": u.get("name") or "", "role": u["role"],
            "status": u.get("status", "active"), "created": u.get("created"), "by": u.get("by"),
            "last_sign_in": u.get("last_sign_in"), "ways": ways(u),
            "passkeys": [{"id": redaction.ours(k["id"]), "name": k.get("name") or "Passkey", "created": k.get("created"),
                          "last_used": k.get("last_used"), "synced": bool(k.get("backed_up"))}
                         for k in u.get("passkeys") or []],
            "sso": bool(u.get("sso")), "reset_pending": bool(u.get("reset_pending")), "apps": {a: r for a, r in (u.get("apps") or {}).items() if a},
            "limited": bool(u.get("apps"))}


def public_invite(h: str, inv: dict) -> dict:
    return {"id": inv["id"], "email": inv["email"], "role": inv["role"], "name": inv.get("name") or "",
            "created": inv.get("created"), "expires": inv.get("exp"), "by": inv.get("by"),
            "reset": bool(inv.get("user")), "org": (inv.get("org") or {}).get("id")}


def active(u: dict | None) -> bool:
    return bool(u) and u.get("status", "active") == "active"


def admins(db: dict) -> list[dict]:
    return [u for u in db["users"].values() if active(u) and u["role"] == "admin"]


def any_way_in(db: dict) -> bool:
    """Can anyone sign in at all (else web sign-in stays closed)?"""
    return any(active(u) and ways(u) for u in db["users"].values())


def role_now(db: dict, uid: str, ceiling: str) -> str | None:
    """The role a session of this account has right now, capped by the web sign-in host's role."""
    u = db["users"].get(uid)
    if not active(u) or not ways(u):
        return None
    return u["role"] if RANK[u["role"]] <= RANK.get(ceiling, 3) else ceiling


def methods(db: dict) -> dict:
    """The sign-in screen's buttons (nothing about who has an account)."""
    sso = db.get("sso") or {}
    return {"password": any(active(u) and u.get("password") and u.get("totp") for u in db["users"].values()),
            "passkey": any(active(u) and u.get("passkeys") for u in db["users"].values()),
            "sso": {"label": sso.get("label") or "single sign-on"} if sso.get("enabled") else None,
            # the owner from before accounts signs in without an email until one is set (pctl users set owner --email)
            "owner": bool(active(db["users"].get(OWNER)) and not db["users"][OWNER].get("email"))}


# --------------------------------------------------------------------------------------------- invitations
def invite(db: dict, email: str, role: str, by: str, days: int = INVITE_DAYS, name: str | None = None) -> tuple[str, dict]:
    email, role, name = norm_email(email), norm_role(role), norm_name(name)
    if not 1 <= int(days) <= MAX_INVITE_DAYS:
        raise UserError(f"an invitation lasts 1 to {MAX_INVITE_DAYS} days")
    if find(db, email):
        raise UserError(f"{email} already has an account: change its role, or reset how it signs in")
    if len(db["users"]) >= MAX_USERS:
        raise UserError(f"at most {MAX_USERS} accounts")
    for h, inv in list(db["invites"].items()):          # a new invitation replaces an older one to the same address
        if _same_email(inv["email"], email) and not inv.get("user"):
            db["invites"].pop(h)
    token = redaction.token()
    rec = {"id": secrets.token_hex(4), "email": email, "role": role, "name": name, "by": by,
           "created": int(_now()), "exp": int(_now() + int(days) * 86400)}
    db["invites"][_hash(token)] = rec
    return token, rec


def reset(db: dict, ident: str, by: str, days: int = INVITE_DAYS) -> tuple[str, dict, dict]:
    """Clear every way an account signs in and give it a link to set new ones (a lost phone, a lost key)."""
    u = find(db, ident)
    if not u:
        raise UserError(f"no account {ident!r}")
    if not u.get("email"):
        raise UserError("this account has no email address yet: pctl users set owner --email you@example.com")
    for h, inv in list(db["invites"].items()):
        if inv.get("user") == u["id"]:
            db["invites"].pop(h)
    u.update(password=None, totp=None, passkeys=[], sso=None, reset_pending=True)
    token = redaction.token()
    rec = {"id": secrets.token_hex(4), "email": u["email"], "role": u["role"], "name": u.get("name") or "", "by": by,
           "user": u["id"], "created": int(_now()), "exp": int(_now() + int(days) * 86400)}
    db["invites"][_hash(token)] = rec
    return token, rec, u


def invitation(db: dict, token: str) -> tuple[str, dict]:
    h = _hash(token)
    inv = db["invites"].get(h)
    if not inv or inv.get("exp", 0) <= _now():
        raise UserError("this invitation link is not valid any more: ask an admin for a new one")
    return h, inv


def revoke_invite(db: dict, invite_id: str) -> dict:
    for h, inv in list(db["invites"].items()):
        if inv["id"] == invite_id:
            return db["invites"].pop(h)
    raise UserError("no such invitation")


def _new_user(db: dict, inv: dict, name: str) -> dict:
    if inv.get("user"):
        u = db["users"].get(inv["user"])
        if not u:
            raise UserError("the account for this link was removed")
        u.pop("reset_pending", None)
        if name:
            u["name"] = name
        return u
    if find(db, inv["email"]):
        raise UserError(f"{inv['email']} already has an account")
    uid = "u" + secrets.token_hex(5)
    u = {"id": uid, "email": inv["email"], "name": name or inv.get("name") or "", "role": inv["role"],
         "status": "active", "created": int(_now()), "by": inv.get("by"), "handle": None,
         "password": None, "totp": None, "passkeys": [], "sso": None}
    db["users"][uid] = u
    if inv.get("org"):
        import orgs
        orgs.joined(db, u, inv["org"])
    return u


def enrol_totp(db: dict, token: str) -> str:
    """The authenticator secret this invitation enrols (made once, kept with the invitation until it is used)."""
    _, inv = invitation(db, token)
    inv.setdefault("totp", wl.new_secret())
    return inv["totp"]


def accept_password(db: dict, token: str, name: str, password: str, code: str, now: float | None = None,
                    steps: dict | None = None) -> dict:
    """`steps`: where the sign-in keeps each account's last used code: the one that joins is used."""
    h, inv = invitation(db, token)
    why = wl.too_weak(password or "")
    if why:
        raise UserError(f"password: {why}")
    step = wl.match_step(inv["totp"], code or "", now or _now()) if inv.get("totp") else None
    if step is None:
        raise UserError("that code does not match: check the phone's clock and type the newest code")
    u = _new_user(db, inv, norm_name(name))
    u.update(password=wl.hash_password(password), totp={"secret": inv["totp"]})
    if steps is not None:
        steps[u["id"]] = step
    db["invites"].pop(h)
    return u


def handle(u: dict) -> bytes:
    """The account's WebAuthn user handle: random, stable, not the email (WebAuthn L3, 14.6.1)."""
    if not u.get("handle"):
        u["handle"] = secrets.token_urlsafe(16)
    return u["handle"].encode()


def by_handle(db: dict, raw: bytes | None) -> dict | None:
    if not raw:
        return None
    return next((u for u in db["users"].values() if u.get("handle") and
                 hmac.compare_digest(u["handle"].encode(), raw)), None)


def invite_handle(db: dict, token: str) -> bytes:
    _, inv = invitation(db, token)
    if inv.get("user"):
        return handle(db["users"][inv["user"]])
    inv.setdefault("handle", secrets.token_urlsafe(16))
    return inv["handle"].encode()


def add_passkey(u: dict, cred: dict, name: str | None) -> dict:
    keys = u.setdefault("passkeys", [])
    if len(keys) >= MAX_PASSKEYS:
        raise UserError(f"at most {MAX_PASSKEYS} passkeys per account")
    if any(k["id"] == cred["id"] for k in keys):
        raise UserError("this passkey is already registered")
    rec = {**cred, "name": norm_name(name) or "Passkey", "created": int(_now()), "last_used": None}
    keys.append(rec)
    return rec


def accept_passkey(db: dict, token: str, name: str, cred: dict, key_name: str | None) -> dict:
    h, inv = invitation(db, token)
    if any(any(k["id"] == cred["id"] for k in (u.get("passkeys") or [])) for u in db["users"].values()):
        raise UserError("this passkey is already registered to an account")
    u = _new_user(db, inv, norm_name(name))
    if not inv.get("user") and inv.get("handle"):
        u["handle"] = inv["handle"]
    add_passkey(u, cred, key_name)
    db["invites"].pop(h)
    return u


def passkey_of(db: dict, cred_id: str) -> tuple[dict, dict] | tuple[None, None]:
    for u in db["users"].values():
        for k in u.get("passkeys") or []:
            if hmac.compare_digest(k["id"].encode(), str(cred_id or "").encode()):
                return u, k
    return None, None


def remove_passkey(u: dict, key_id: str) -> dict:
    keys = u.get("passkeys") or []
    k = next((k for k in keys if k["id"] == key_id), None)
    if not k:
        raise UserError("no such passkey")
    if len(ways(u)) == 1 and len(keys) == 1:
        raise UserError("this is the account's only way to sign in: add another passkey first")
    u["passkeys"] = [x for x in keys if x["id"] != key_id]
    return k


# ------------------------------------------------------------------------------------------- administration
def _guard_last_admin(db: dict, u: dict) -> None:
    if u["role"] == "admin" and active(u) and len(admins(db)) <= 1:
        raise UserError("this is the last active admin: make someone else an admin first")


def set_role(db: dict, ident: str, role: str) -> dict:
    u = find(db, ident)
    if not u:
        raise UserError(f"no account {ident!r}")
    role = norm_role(role)
    if role != "admin":
        _guard_last_admin(db, u)
    else:
        import orgs
        u.pop("apps", None)               # an admin administers the whole server
        orgs.forget(db, u["id"])          # and is in no organization: has all of them
    u["role"] = role
    return u


def set_apps(db: dict, ident: str, apps) -> dict:
    """Limit an account to some apps, each with its role there ({} lifts the limit; appscope.py)."""
    import appscope
    u = find(db, ident)
    if not u:
        raise UserError(f"no account {ident!r}")
    import orgs
    try:
        lim = appscope.normalize(apps, u["role"])
    except appscope.ScopeError as e:
        raise UserError(str(e)) from None
    if lim or any(u["id"] in o["people"] for o in orgs.of(db).values()):
        u["apps"] = lim or dict(orgs.NOTHING)            # nothing but what its organizations have, also once it leaves them
    else:
        u.pop("apps", None)
    return u


def apps_now(db: dict, uid: str) -> dict:
    """The apps a session of this account is limited to right now ({} = not limited), those of its organizations with them."""
    import orgs
    return orgs.access(db, db["users"].get(uid) or {})


def set_active(db: dict, ident: str, on: bool) -> dict:
    u = find(db, ident)
    if not u:
        raise UserError(f"no account {ident!r}")
    if not on:
        _guard_last_admin(db, u)
    u["status"] = "active" if on else "disabled"
    return u


def remove(db: dict, ident: str) -> dict:
    u = find(db, ident)
    if not u:
        raise UserError(f"no account {ident!r}")
    _guard_last_admin(db, u)
    import orgs
    orgs.forget(db, u["id"])
    for h, inv in list(db["invites"].items()):
        if inv.get("user") == u["id"]:
            db["invites"].pop(h)
    return db["users"].pop(u["id"])


def set_email(db: dict, ident: str, email: str) -> dict:
    u = find(db, ident)
    if not u:
        raise UserError(f"no account {ident!r}")
    email = norm_email(email)
    other = find(db, email)
    if other and other is not u:
        raise UserError(f"{email} belongs to another account")
    u["email"] = email
    return u


def set_owner_credentials(db: dict, password: dict, totp_secret: str, by: str) -> dict:
    """`pctl access web setup` over SSH: the owner's password and code (the recovery path, always available)."""
    u = db["users"].get(OWNER)
    if not u:
        u = db["users"][OWNER] = {"id": OWNER, "email": None, "name": "Owner", "role": "admin", "status": "active",
                                  "created": int(_now()), "by": by, "handle": None, "passkeys": [], "sso": None}
    u.update(password=password, totp={"secret": totp_secret}, status="active", role="admin")
    u.pop("reset_pending", None)
    return u


# ---------------------------------------------------------------------------------------------- sign-in
_DUMMY = None


def check_password(db: dict, ident: str, password: str, code: str, now: float, steps: dict) -> tuple[dict, int] | None:
    """Email (or "owner") + password + code. Every attempt costs one scrypt, known account or not."""
    global _DUMMY
    u = find(db, ident)
    if not u and not str(ident or "").strip() and OWNER in db["users"]:
        u = db["users"][OWNER]                    # the owner's own sign-in screen before accounts: no name typed
    rec = (u or {}).get("password")
    if not rec:
        _DUMMY = _DUMMY or wl.hash_password(secrets.token_urlsafe(16))
        rec = _DUMMY
    ok = wl.verify_password(rec, password or "")
    if not (u and active(u) and ok and u.get("totp")):
        return None
    step = wl.match_step(u["totp"]["secret"], code or "", now, int(steps.get(u["id"], 0)))
    return (u, step) if step is not None else None


def signed_in(u: dict, how: str) -> None:
    u["last_sign_in"] = {"at": int(_now()), "how": how}


def sso_user(db: dict, conf: dict, who: dict, invite_hash: str | None = None) -> tuple[dict, str]:
    """The account a single sign-on identity opens: (account, how it was found). who = oidc.identity(...)."""
    import oidc
    bound = next((u for u in db["users"].values() if (u.get("sso") or {}).get("iss") == who["iss"]
                  and (u.get("sso") or {}).get("sub") == who["sub"]), None)
    if bound:
        if not active(bound):
            raise UserError("this account is disabled")
        return bound, "known"
    email = who["email"] if who["email_verified"] else None
    if invite_hash:
        inv = db["invites"].get(invite_hash)
        if not inv or inv.get("exp", 0) <= _now():
            raise UserError("this invitation link is not valid any more: ask an admin for a new one")
        if not _same_email(email, inv["email"]):
            raise UserError(f"this invitation is for {inv['email']}, but the provider signed you in as "
                            f"{who['email'] or 'someone without an email address'}"
                            + ("" if who["email_verified"] or not who["email"] else " (not verified)"))
        u = _new_user(db, inv, norm_name(who.get("name")))
        u["sso"] = {"iss": who["iss"], "sub": who["sub"], "linked": int(_now())}
        db["invites"].pop(invite_hash)
        return u, "invited"
    if not email:
        raise UserError("the provider did not confirm an email address for this sign-in")
    vouched = oidc.domain_allowed(conf, who)
    u = find(db, email)
    if u:
        if not active(u):
            raise UserError("this account is disabled")
        if u.get("sso"):
            raise UserError("this account is linked to another single sign-on identity")
        if not vouched:
            # an address alone is not enough to take over an account that signs in another way
            raise UserError(f"{email} signs in with a passkey or a password here; single sign-on links an existing "
                            "account only for the organisation's own domains, or after an admin resets its sign-in")
        u["sso"] = {"iss": who["iss"], "sub": who["sub"], "linked": int(_now())}
        return u, "linked"
    if conf.get("join_role") and vouched:
        if len(db["users"]) >= MAX_USERS:
            raise UserError(f"at most {MAX_USERS} accounts")
        u = _new_user(db, {"email": norm_email(email), "role": conf["join_role"], "by": "sso:domain"},
                      norm_name(who.get("name")))
        u["sso"] = {"iss": who["iss"], "sub": who["sub"], "linked": int(_now())}
        return u, "joined"
    raise UserError(f"{email} has no account here: ask an admin for an invitation")
