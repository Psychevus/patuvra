"""Bridge's side of organizations (docs/organizations.md): what an admin of the server does with them, and what a manager does with the people of their own.

Whether somebody is a manager is read from the list of accounts at each request. A manager has no other right on the server than the deploy role on the
organization's apps: the account is a limited one like any other (appscope.py), and these requests are the few that are open to it."""
from __future__ import annotations

import orgs
import users as us

ADMINS = ("/api/org/make", "/api/org/change", "/api/org/remove")
MANAGERS = ("/api/org/invite", "/api/org/person", "/api/org/leave", "/api/org/withdraw")
POST = ADMINS + MANAGERS


def listed(team, meta: dict) -> dict:
    """All of them for an admin; for everybody else those they are in, with the people only for a manager."""
    db, me = team._db(), meta.get("user") or us.OWNER
    if meta["role"] == "admin" and not meta.get("apps"):
        return {"admin": True, "orgs": [orgs.shown(db, i, admin=True) for i in sorted(orgs.of(db))], "me": me}
    mine = orgs.managed(db, me) if meta.get("web") else []
    return {"admin": False, "orgs": [orgs.shown(db, i, people=i in mine) for i, o in sorted(orgs.of(db).items()) if meta.get("web") and me in o["people"]], "me": me}


def usage(team, meta: dict, query: dict) -> dict:
    import usage as u
    try:
        return u.asked(team.pctl, team.pctl.Ctx(), {k: (query.get(k) or [""])[0] for k in ("month", "since", "until", "by", "org")}, meta.get("apps"))
    except u.UsageError as e:
        raise us.UserError(str(e)) from None


def allowed(team, path: str, body: dict, meta: dict) -> None:
    if meta["role"] == "admin" and not meta.get("apps"):
        return
    if path in ADMINS or not meta.get("web") or str(body.get("org") or "") not in orgs.managed(team._db(), meta.get("user")):
        raise us.UserError("this is for a manager of the organization" if path in MANAGERS else "this is for an admin of the server")


def widens(db: dict, path: str, body: dict) -> bool:
    """Whether somebody has more afterwards than before: then it asks who is there (stepup.py)."""
    if path in ("/api/org/invite", "/api/org/change", "/api/org/person"):
        o = orgs.of(db).get(str(body.get("org") or "")) or {"apps": [], "people": {}}
        if path == "/api/org/change":
            return bool(o["people"]) and any(a not in o["apps"] for a in body.get("apps") or [])
        if path == "/api/org/person":
            old, new = o["people"].get(str(body.get("id") or "")), body.get("apps") or {}
            worth = {"read": 1, "deploy": 2, "manager": 3}
            return not old or worth.get(str(body.get("role")), 3) > worth[old["role"]] or any(
                orgs.ON_APP.get(str(new.get(a, body.get("role"))), 2) > orgs.ON_APP.get(old["apps"].get(a, old["role"]), 2) for a in o["apps"])
        return True
    return False


def post(team, path: str, body: dict, meta: dict, who: str) -> dict:
    allowed(team, path, body, meta)
    admin, oid = meta["role"] == "admin" and not meta.get("apps"), str(body.get("org") or "")
    if path == "/api/org/make":
        with team._edit() as db:
            orgs.make(db, oid, str(body.get("name") or ""), body.get("customer") or "")
            orgs.set_apps(db, oid, body.get("apps") or [])
            out = orgs.shown(db, oid, admin=admin)
        team._event("org.made", org=oid, name=out["name"], apps=out["apps"], by=who)
        return {"org": out}
    if path == "/api/org/change":
        with team._edit() as db:
            orgs.change(db, oid, body.get("name"), body.get("customer"))
            if "apps" in body:
                orgs.set_apps(db, oid, body["apps"] or [])
            out = orgs.shown(db, oid, admin=admin)
        team._event("org.changed", org=oid, name=out["name"], apps=out["apps"], by=who)
        return {"org": out}
    if path == "/api/org/remove":
        with team._edit() as db:
            o, gone = orgs.remove(db, oid)
        team._event("org.removed", org=oid, name=o["name"], people=len(gone), by=who)
        return {"removed": oid, "people": len(gone)}
    if path == "/api/org/invite":
        team._link("")                                       # refuse early when there is no address to send people to
        with team._edit() as db:
            token, rec = orgs.invited(db, oid, str(body.get("email") or ""), str(body.get("role") or "read"), who, int(body.get("days") or us.INVITE_DAYS),
                                      body.get("name"), body.get("apps"), admin=admin)
        team._event("user.invited", email=rec["email"], role=rec["org"]["role"], org=oid, expires=rec["exp"], by=who)
        return {"invite": us.public_invite("", rec), "link": team._link(token)}
    if path == "/api/org/person":
        with team._edit() as db:
            u = orgs.put(db, oid, str(body.get("id") or ""), str(body.get("role") or ""), body.get("apps"), admin=admin)
            out = orgs.shown(db, oid, admin=admin)
        team._event("org.person", org=oid, user=u["id"], email=u.get("email"), role=body.get("role"), apps=body.get("apps") or None, by=who)
        return {"org": out}
    if path == "/api/org/leave":
        uid = str(body.get("id") or "")
        if uid == meta.get("user") and not admin:
            raise us.UserError("you cannot take yourself out: another manager or an admin of the server can")
        with team._edit() as db:
            u = orgs.leave(db, oid, uid)
            out = orgs.shown(db, oid, admin=admin)
        team._event("org.left", org=oid, user=uid, email=u.get("email"), by=who)
        return {"org": out}
    with team._edit() as db:                                 # withdraw
        if not any(i["id"] == body.get("id") and (i.get("org") or {}).get("id") == oid for i in db["invites"].values()):
            raise us.UserError("no such invitation")
        inv = us.revoke_invite(db, str(body["id"]))
    team._event("user.invite_revoked", email=inv["email"], org=oid, by=who)
    return {"revoked": inv["id"]}
