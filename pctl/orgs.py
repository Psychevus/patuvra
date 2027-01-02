"""Organizations (docs/organizations.md): some of the server's apps, and the people who work on them, under one name.

    "orgs": {"acme": {"name": "Acme GmbH", "customer": "cus_123", "apps": ["shop", "blog"], "created": ...,
                      "people": {"u1a2b3c4d5": {"role": "deploy", "apps": {"blog": "read"}}}}}      in the list of accounts (users.py)

Somebody in an organization sees its apps, those of their other organizations and those they were given by name (`pctl users apps`), and nothing else of
the server. `read` and `deploy` are roles on every app of the organization, unless `apps` says another one for an app (`none` hides it). A `manager`
may deploy, and invites, changes and removes the organization's people without being an admin of anything. An app belongs to one organization at most:
that is whose usage it is (usage.py). An admin of the server is in none: it has all of them.

Who leaves the last organization sees nothing then, and not everything."""
from __future__ import annotations

import re
import time

import appscope
import users as us

ROLES = ("read", "deploy", "manager")
ON_APP = {"none": 0, "read": 1, "deploy": 2}
MOST = 100
NOTHING = {"": "none"}                               # a limit that no app fits: {} would be "every app"


def of(db: dict) -> dict:
    return db.setdefault("orgs", {})


def need(db: dict, oid: str) -> dict:
    o = of(db).get(str(oid or ""))
    if not o:
        raise us.UserError(f"no organization {str(oid)[:40]!r}")
    return o


def _name(name) -> str:
    n = us.norm_name(name)
    if not n:
        raise us.UserError("an organization has a name")
    return n


def _customer(said) -> str:
    c = str(said or "").strip()
    if len(c) > 100 or not c.isprintable():
        raise us.UserError("the customer is what your billing calls it: up to 100 characters in one line")
    return c


def make(db: dict, oid: str, name: str, customer: str = "") -> dict:
    if not appscope.APP_RE.fullmatch(str(oid or "")):
        raise us.UserError("the id of an organization is like an app's name: small letters, digits and hyphens, up to 31")
    if oid in of(db):
        raise us.UserError(f"there is an organization {oid} already")
    if len(of(db)) >= MOST:
        raise us.UserError(f"at most {MOST} organizations")
    of(db)[oid] = {"name": _name(name), "customer": _customer(customer), "apps": [], "people": {}, "created": int(time.time())}
    return of(db)[oid]


def change(db: dict, oid: str, name=None, customer=None) -> dict:
    o = need(db, oid)
    if name is not None:
        o["name"] = _name(name)
    if customer is not None:
        o["customer"] = _customer(customer)
    return o


def set_apps(db: dict, oid: str, apps: list) -> dict:
    """Exactly these. What was said for one of its people about an app that is taken out goes with it."""
    o = need(db, oid)
    want = sorted({str(a) for a in apps or []})
    for a in want:
        if not appscope.APP_RE.fullmatch(a):
            raise us.UserError(f"{a[:40]!r} is not an app name")
        if other := owner(db, a, but=oid):
            raise us.UserError(f"{a} belongs to {of(db)[other]['name']} ({other}): take it out there first")
    if len(want) > appscope.MAX_APPS:
        raise us.UserError(f"at most {appscope.MAX_APPS} apps")
    o["apps"] = want
    for x in o["people"].values():
        x["apps"] = {a: r for a, r in (x.get("apps") or {}).items() if a in want}
    return o


def owner(db: dict, app: str, but: str | None = None) -> str | None:
    return next((i for i, o in of(db).items() if i != but and app in o["apps"]), None)


def _person(o: dict, role: str, apps) -> dict:
    if role not in ROLES:
        raise us.UserError("the role in an organization is read, deploy or manager")
    apps = apps or {}
    if not isinstance(apps, dict):
        raise us.UserError("apps must be a table of app = role")
    if role == "manager" and apps:
        raise us.UserError("a manager may deploy every app of the organization: roles for single apps are for the others")
    for a, r in apps.items():
        if a not in o["apps"]:
            raise us.UserError(f"{str(a)[:40]} is no app of {o['name']}")
        if r not in ON_APP:
            raise us.UserError(f"{a}: the role on an app is none, read or deploy")
    return {"role": role, "apps": {a: apps[a] for a in sorted(apps)}}


def _account_role(x: dict) -> str:
    return "deploy" if x["role"] != "read" or "deploy" in x["apps"].values() else "read"


def put(db: dict, oid: str, ident: str, role: str, apps=None, *, admin: bool) -> dict:
    """An account into the organization, or its role there. `admin`: of the server; a manager changes only who is in it already."""
    o, u = need(db, oid), us.find(db, ident)
    if not u or not admin and u["id"] not in o["people"]:
        raise us.UserError(f"{str(ident)[:80]} is not in {o['name']}" + (": invite them (pctl org invite)" if admin else ": invite them, or ask an admin of the server when they have an account here"))
    if u["role"] == "admin":
        raise us.UserError(f"{u.get('email') or u['id']} is an admin of the server, who has every organization: lower the role first (pctl users role)")
    x = _person(o, role, apps)
    if us.RANK[_account_role(x)] > us.RANK[u["role"]]:
        if not admin:
            raise us.UserError("this account may only read on this server: an admin of the server has to change that")
        _raise(db, u)
    if u["id"] not in o["people"] and not u.get("apps"):
        u["apps"] = dict(NOTHING)                    # what it saw until now, every app, ends here
    o["people"][u["id"]] = x
    return u


def _raise(db: dict, u: dict) -> None:
    """From read to deploy. What else it was given stays what it was worth: the account's own role had held it down to reading."""
    u["apps"] = {a: "read" if r == "deploy" else r for a, r in (u.get("apps") or {}).items()}
    for o in of(db).values():
        if x := o["people"].get(u["id"]):
            o["people"][u["id"]] = {"role": "read", "apps": {a: "read" if r == "deploy" else r for a, r in x["apps"].items()}}
    u["role"] = "deploy"


def invited(db: dict, oid: str, email: str, role: str, by: str, days: int = us.INVITE_DAYS, name=None, apps=None, *, admin: bool) -> tuple[str, dict]:
    """A link for somebody who has no account yet: it makes one that is in this organization and sees nothing else."""
    o = need(db, oid)
    x, email = _person(o, role, apps), us.norm_email(email)
    if us.find(db, email):
        raise us.UserError(f"{email} has an account on this server already: " + ("add it (pctl org person)" if admin else "ask an admin of the server to add it"))
    if not admin and any((i.get("org") or {}).get("id") != oid and i["email"].casefold() == email.casefold() for i in db["invites"].values()):
        raise us.UserError(f"somebody else has invited {email} to this server: ask an admin of the server")
    token, rec = us.invite(db, email, _account_role(x), by, days, name)
    rec["org"] = {"id": oid, **x}
    return token, rec


def joined(db: dict, u: dict, asked: dict) -> None:
    """The invitation was accepted. An organization that is gone meanwhile leaves an account that sees nothing."""
    u["apps"] = dict(NOTHING)
    if o := of(db).get(asked["id"]):
        o["people"][u["id"]] = {"role": asked["role"], "apps": {a: r for a, r in asked["apps"].items() if a in o["apps"]}}


def leave(db: dict, oid: str, uid: str) -> dict:
    o = need(db, oid)
    if uid not in o["people"]:
        raise us.UserError(f"{str(uid)[:80]} is not in {o['name']}")
    del o["people"][uid]
    u = db["users"][uid]
    if u["role"] != "admin" and not u.get("apps"):
        u["apps"] = dict(NOTHING)
    return u


def remove(db: dict, oid: str) -> tuple[dict, list[str]]:
    """The apps go on, and the accounts stay, seeing what is left to them. Its invitations end."""
    o = need(db, oid)
    gone = [uid for uid in list(o["people"]) if leave(db, oid, uid)]
    for h, inv in list(db["invites"].items()):
        if (inv.get("org") or {}).get("id") == oid:
            del db["invites"][h]
    return of(db).pop(oid), gone


def forget(db: dict, uid: str) -> None:
    """The account was removed."""
    for o in of(db).values():
        o["people"].pop(uid, None)


def access(db: dict, u: dict) -> dict:
    """The apps this account sees, each with its role there. {}: every app."""
    if u.get("role") == "admin":
        return {}
    out, inside = dict(u.get("apps") or {}), [o for o in of(db).values() if u.get("id") in o["people"]]
    for o in inside:
        x = o["people"][u["id"]]
        for a in o["apps"]:
            r = "deploy" if x["role"] == "manager" else x["apps"].get(a, x["role"])
            if ON_APP[r] > ON_APP[out.get(a, "none")]:
                out[a] = r
    seen = {a: r for a, r in out.items() if ON_APP.get(r)}
    return seen or (dict(NOTHING) if out or inside else {})


def managed(db: dict, uid: str | None) -> list[str]:
    u = db["users"].get(uid or "")
    return [i for i, o in of(db).items() if (o["people"].get(uid) or {}).get("role") == "manager"] if us.active(u) else []


def shown(db: dict, oid: str, people: bool = True, admin: bool = False) -> dict:
    """`people`: for those who may change them. `admin`: with what the billing calls it, which is not theirs to see."""
    o = need(db, oid)
    out = {"id": oid, "name": o["name"], "apps": o["apps"], "size": len(o["people"])}
    if people:
        who = [(db["users"].get(uid) or {"id": uid}, x) for uid, x in o["people"].items()]
        out |= {**({"customer": o.get("customer") or None} if admin else {}), "created": o.get("created"),
                "people": sorted(({"id": u["id"], "email": u.get("email"), "name": u.get("name"), "status": u.get("status", "active"), "role": x["role"], "apps": x["apps"],
                                   "last_sign_in": u.get("last_sign_in")} for u, x in who), key=lambda r: (r["role"] != "manager", (r["email"] or r["id"]).lower())),
                "invites": [{"id": i["id"], "email": i["email"], "role": i["org"]["role"], "exp": i["exp"]} for i in db["invites"].values()
                            if (i.get("org") or {}).get("id") == oid and i.get("exp", 0) > time.time()]}
    return out


def pairs(words: list[str]) -> dict:
    """APP=read, APP=deploy, APP=none, as they are typed."""
    out = {}
    for w in words:
        app, sep, role = w.partition("=")
        if not sep or not re.fullmatch(r"none|read|deploy", role):
            raise us.UserError(f"{w!r}: write APP=read, APP=deploy or APP=none")
        out[app] = role
    return out
