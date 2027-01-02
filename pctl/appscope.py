"""Per-app access for people who sign in to Bridge (docs/team.md, "Limited to some apps").

An account can be limited to a list of apps, each with its own role: `{"shop": "deploy", "blog": "read"}`. A limited
account sees those apps and nothing else of the server: no other app's name, no server, data, doctor or event pages,
no platform settings. On each listed app it may do what its role there allows. That role is never above the account's
own role. Admins are never limited: administering the server is server-wide.

The broker decides with this module on every request, after the session's role check:

* GET: only the routes in SCOPED_GET, and only for an app on the list. The overview keeps the listed apps only.
* POST: only the routes in SCOPED_POST, for an app on the list, with that app's role.

A route that is not listed is refused for a limited account. That is how a new route stays closed until someone
decides otherwise, as in roles.py.
"""
from __future__ import annotations

import re

RANK = {"none": 0, "read": 1, "deploy": 2, "admin": 3}
APP_RE = re.compile(r"^[a-z][a-z0-9-]{0,30}$")
SCOPED_ROLES = ("read", "deploy")
MAX_APPS = 200

# route -> where the app is named ("app" key of the query or body; "scope" = "app/env" for metrics)
SCOPED_GET = {"/api/app": "app", "/api/diff": "app", "/api/logs": "app", "/api/signals": "app", "/api/jobs": "app",
              "/api/canary": "app", "/api/build-log": "app", "/api/app/settings": "app", "/api/metrics": "scope",
              "/api/onboarding/progress": "app"}
SCOPED_FREE_GET = {"/api/session", "/api/account", "/api/overview", "/api/traffic", "/api/orgs", "/api/usage", "/api/laptops", "/api/laptop/request"}   # filtered or about the person only
SCOPED_POST = {"/api/rollback": ("app", "deploy"), "/api/approve": ("app", "deploy"),
               "/api/preview-link": ("app", "deploy"), "/api/jobs/run": ("app", "deploy"),
               "/api/canary": ("app", "deploy"), "/api/autodeploy/retry": ("app", "deploy"),
               "/api/app/settings/propose": ("app", "deploy"), "/api/app/settings/apply": ("app", "deploy")}
SCOPED_FREE_POST_PREFIX = ("/api/account/",)                                  # one's own passkeys and password
SCOPED_FREE_POST = {"/api/sessions/revoke", "/api/laptop/decide", "/api/laptop/end",       # one's own sessions and laptops
                    "/api/org/invite", "/api/org/person", "/api/org/leave", "/api/org/withdraw"}      # a manager's own organization (orgapi.py)


class ScopeError(Exception):
    pass


def normalize(apps, account_role: str) -> dict:
    """Validate a limit as given by an admin: {app: role}; {} lifts it."""
    if apps in (None, {}):
        return {}
    if account_role == "admin":
        raise ScopeError("an admin administers the whole server: lower the role first, then limit it to apps")
    if not isinstance(apps, dict) or len(apps) > MAX_APPS:
        raise ScopeError("apps must be a table of app = role")
    out = {}
    for app, role in apps.items():
        if not isinstance(app, str) or not APP_RE.match(app):
            raise ScopeError(f"{str(app)[:40]!r} is not an app name")
        if role not in SCOPED_ROLES:
            raise ScopeError(f"{app}: the role on an app is read or deploy")
        out[app] = role
    return dict(sorted(out.items()))


def parse_pairs(words: list[str]) -> dict:
    out = {}
    for w in words:
        app, sep, role = w.partition("=")
        if not sep:
            raise ScopeError(f"{w!r}: write APP=read or APP=deploy")
        out[app.strip()] = role.strip()
    return out


def role_on(meta: dict, app: str | None) -> str:
    """The session's role on one app: its own role if it is not limited, else the lower of the two."""
    lim = meta.get("apps")
    if not lim:
        return meta.get("role", "read")
    if not app or app not in lim:
        return "none"
    own = meta.get("role", "read")
    return lim[app] if RANK[lim[app]] <= RANK.get(own, 0) else own


def _app_from(kind: str, data: dict) -> str | None:
    v = str((data or {}).get(kind) or "")
    if kind == "scope":
        v = v.split("/", 1)[0] if "/" in v else ""
    return v or None


def check_get(meta: dict, path: str, query: dict) -> str | None:
    """None when a limited session may read this; else the reason. Unlimited sessions always pass."""
    if not meta.get("apps"):
        return None
    if path in SCOPED_FREE_GET:
        return None
    kind = SCOPED_GET.get(path)
    if not kind:
        return "this account is limited to some apps: this page is about the whole server"
    app = _app_from(kind, query)
    if RANK[role_on(meta, app)] < RANK["read"]:
        return "this account has no access to that app"
    return None


def check_post(meta: dict, path: str, body: dict) -> str | None:
    if not meta.get("apps"):
        return None
    if path in SCOPED_FREE_POST or path.startswith(SCOPED_FREE_POST_PREFIX):
        return None
    rule = SCOPED_POST.get(path)
    if not rule:
        return "this account is limited to some apps: this action is about the whole server"
    kind, need = rule
    app = _app_from(kind, body)
    have = role_on(meta, app)
    if RANK[have] < RANK[need]:
        return "this account has no access to that app" if have == "none" else f"this needs the {need} role on {app}"
    return None


def filter_overview(meta: dict, ov: dict) -> dict:
    """What a limited account's overview shows: its apps (with their live state) and the version; nothing else."""
    if not meta.get("apps"):
        return ov
    lim = meta["apps"]
    plat = ov.get("platform") or {}
    return {"apps": [a for a in ov.get("apps") or [] if a.get("name") in lim], "ts": ov.get("ts"),
            "limited": sorted(a for a in lim if a), "host": {}, "proxy": ov.get("proxy"), "events": [
                e for e in ov.get("events") or [] if e.get("app") in lim],
            "findings": [], "capacity": {}, "stories": [], "automation": None, "switching": None,
            "platform": {"version": plat.get("version"), "product": plat.get("product"), "instance": plat.get("instance")}}


def filter_traffic(meta: dict, tr: dict) -> dict:
    """Live traffic for a limited account: its apps' rows only, and no server-wide total."""
    if not meta.get("apps"):
        return tr
    lim = meta["apps"]
    return {"apps": [r for r in tr.get("apps") or [] if r.get("app") in lim], "minutes": tr.get("minutes"),
            "until": tr.get("until"), "total": None}


FILTERS = {"/api/overview": filter_overview, "/api/traffic": filter_traffic}
