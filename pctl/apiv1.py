"""The versioned API, `/api/v1` (docs/api-v1.md, docs/openapi.json): a small part of what Bridge can do, for programs, that keeps its shape.

Bridge's own `/api/...` changes with its pages. What is listed here does not: within v1 a field is added, never taken away or given another meaning, and a request
that worked goes on working. One table says all of it, and the OpenAPI document is made of that table (`pctl api-doc`), so the two cannot say different things.

The broker calls `answer` after it has established who asks (console.py); what changes something is done by root (rootcall.py), as for Bridge."""
from __future__ import annotations

import json

import appscope
from product import PRODUCT

VERSION = "1.0"
BASE = "/api/v1"
RANK = {"none": 0, "read": 1, "deploy": 2, "admin": 3}                 # none: asked before anybody is known (OPEN)
S, I, B = {"type": "string"}, {"type": "integer"}, {"type": "boolean"}


def _obj(need: str = "", **props) -> dict:
    return {"type": "object", "properties": props, "required": need.split()} if need else {"type": "object", "properties": props}


def _list(of: dict) -> dict:
    return {"type": "array", "items": of}


def _or_null(of: dict) -> dict:
    return {**of, "type": [of["type"], "null"]}


FILES = {**_obj("compose.yaml paas.toml", **{"compose.yaml": S, "paas.toml": S}), "additionalProperties": False}
ENVIRONMENT = _obj("app env release health hosts", app=S, env=S, release=S, since=_or_null(S), health={"type": "string", "enum": ["healthy", "starting", "unhealthy", "down", "unknown"]},
                   hosts=_list(S), containers=I)
REVIEW = _obj("app new base changed nothing diff environments leaves validation risks mode", app=S, new=B, base=S, changed=_list(S), nothing=B, diff=S,
              environments={"type": "object", "additionalProperties": _obj("release redeploys hosts", release=S, live=_or_null(S), redeploys=B, hosts=_list(S), enabled=B, memory=I)},
              leaves=_list(S), validation=_obj("ok errors", ok=B, errors=_list(S)), risks=_list(_obj("level text", level=S, text=S)), mode=S)
APPLIED = _obj("app commit unit since ended base", app=S, base=S, commit=_or_null(S), unit=_or_null(S), since=S, environments={"type": "object"},
               ended=_list(_obj("env volumes_kept", env=S, volumes_kept=_list(S))))
APP_Q, ENV_Q = ("app", S, True, "the app's name"), ("env", S, True, "the environment, for example production")


def _count(name: str, usual: int, most: int, what: str) -> tuple:
    return name, {"type": "integer", "minimum": 1, "maximum": most, "default": usual}, False, what


USED = _obj("period app env minutes", period=S, org=_or_null(S), customer=_or_null(S), app=S, env=S, minutes=I, cpu_seconds={"type": "number"}, memory_gib_hours={"type": "number"}, storage_gib_hours={"type": ["number", "null"]},
            requests=I, response_bytes=I)
# path -> (method, role, query parameters (name, schema, needed, what it is) or the body's schema, what it does, the answer's schema)
ROUTES: dict[str, tuple] = {
    "/server": ("GET", "read", [], "Which server this is. Its version, and how a change reaches its state repository: `local-commit`: this API can make it; else `pull-request` or `manual`",
                _obj("api product version mode", api=S, product=S, version=S, instance=S, domain=S, mode=S)),
    "/environments": ("GET", "read", [], "Every environment that serves. With its release, its public names and its health", _obj("environments", environments=_list(ENVIRONMENT))),
    "/app": ("GET", "read", [APP_Q], "An app's two files as Git has them. `base` is what a change is made against", _obj(
        "app exists files base mode environments", app=S, exists=B, files={"type": "object", "additionalProperties": S}, base=S, mode=S, environments=_list(S))),
    "/app/review": ("POST", "admin", {**_obj("app files", app=S, files=FILES), "additionalProperties": False}, "What these files would change. The difference, the validator's word for each environment, the risks. Changes nothing",
                    REVIEW),
    "/app/apply": ("POST", "admin", {**_obj("app files base", app=S, files=FILES, base=S, end=_list(S)), "additionalProperties": False},
                   "Commits the files, signed, and starts the deploy. `base` is the review's: refused when Git has something else since. `end` names environments that the files have no more and whose containers go; "
                   "their data stays. The answer's `base` is that of the new files: `/app` gives it as soon as this server has read the commit", APPLIED),
    "/app/remove": ("POST", "admin", {**_obj("app confirm", app=S, confirm=S), "additionalProperties": False}, "Takes the app out of Git and ends its environments. Volumes, databases and backups stay. `confirm` is the app's name",
                    _obj("app ended", app=S, commit=_or_null(S), unit=_or_null(S), ended=APPLIED["properties"]["ended"], nothing=B)),
    "/progress": ("GET", "read", [APP_Q, ENV_Q, ("commit", S, True, "from the answer of apply"), ("unit", S, True, "from the answer of apply"), ("since", S, True, "from the answer of apply")],
                  "How far the deploy of that commit is. Ask again until `done`", _obj("done stages", done=B, result=_or_null(S), release=_or_null(S), stages=_list(_obj("id label state", id=S, label=S, state={
                      "type": "string", "enum": ["waiting", "active", "done", "failed"]}, detail=_or_null(S))), approval=_or_null(S), why=_or_null(_obj(title=S, explanation=S, actions=_list(S))))),
    "/releases": ("GET", "read", [APP_Q, ENV_Q], "What was deployed there. The last 60 entries, oldest first", _obj("active history", active=_or_null(S), history=_list(_obj("ts release result", ts=S, release=S, result=S)))),
    "/rollback": ("POST", "deploy", {**_obj("app env confirm", app=S, env=S, confirm=S, to=S), "additionalProperties": False}, "Back to the release before. Or to `to`; `confirm` is APP/ENV", _obj("result", result={})),
    "/approve": ("POST", "deploy", {**_obj("app env release", app=S, env=S, release=S), "additionalProperties": False}, "Lets a release go on that the risk gate holds", _obj("approved", approved={})),
    "/logs": ("GET", "read", [APP_Q, ENV_Q, ("service", S, False, "one part of the app; without it the one that visitors reach"), _count("n", 200, 2000, "how many lines; a search gives at most 1000"),
                                ("search", S, False, "only lines that have this text, large or small letters alike; looked for back in time"),
                                ("since", S, False, "not older than this: `30m`, `2h`, `7d`, or a time as RFC 3339 has it"), ("until", S, False, "not newer than this, written the same way")],
              "The last lines of a part's log. Known secrets are taken out. With `search`, `since` or `until` the answer also says how far back it was looked: `complete` is false when there may be older lines, `why` says why, "
              "and the same request with `until` set to `back_to` goes on from there",
              _obj("lines", lines=_list(S), looked_at=I, back_to=_or_null(S), complete=B, why={"type": ["string", "null"], "enum": ["found", "size", "time", "lines", None]}, lost=I)),
    "/logs/follow": ("GET", "read", [APP_Q, ENV_Q, ("service", S, False, "one part of the app; without it the one that visitors reach"), ("after", S, False, "from the answer before; without it the last `n` lines come at once"),
                                       ("n", {"type": "integer", "minimum": 0, "maximum": 2000, "default": 50}, False, "how many lines to begin with"),
                                       ("wait", {"type": "integer", "minimum": 0, "maximum": 25, "default": 20}, False, "seconds to wait for a line")],
                     "New lines of a part's log. The answer comes as soon as there are some, or without any after `wait`; ask again with its `after`, and none is missed. `busy`: too many wait already, so ask again "
                     "in two seconds. `lost`: lines of all containers together that the journal dropped in that time", _obj("service lines after busy", service=S, lines=_list(S), after=S, busy=B, lost=I)),
    "/usage": ("GET", "read", [("month", S, False, "`2026-12`; without it and without `since` this month"), ("since", S, False, "a day or an hour in UTC, instead of a month"), ("until", S, False, "up to there, not with it"),
                                 ("by", {"type": "string", "enum": ["hour", "day", "month"]}, False, "how it is summed; by month if not said"), ("org", S, False, "only this organization's apps")],
               "What each app used, from the hours that are over. `minutes` is how much of the time somebody looked: a program that bills reads it before the rest. `storage_gib_hours` is null where nothing was measured. "
               "docs/usage.md says how each figure comes about. A key that is limited to some apps sees those", _obj("on rows", on=B, counted_to=_or_null(S), rows=_list(USED), **{"from": _or_null(S), "to": _or_null(S)})),
    "/me": ("GET", "read", [], "What this key may do. And until when. `limited`: it sees the apps in `apps` and nothing else, no app when that is empty", _obj("role limited expires", role=S, limited=B, apps={"type": "object", "additionalProperties": S}, name=_or_null(S), by=_or_null(S), expires=I)),
    "/login": ("POST", "none", {**_obj("name role", name=S, role={"type": "string", "enum": ["read", "deploy"]}), "additionalProperties": False},
               "A laptop asks to be let in. A person signed in to Bridge types `user_code` at `verification_uri`; meanwhile the laptop asks `/login/token` every `interval` seconds. As in RFC 8628",
               _obj("device_code user_code verification_uri expires_in interval", device_code=S, user_code=S, verification_uri=S, expires_in=I, interval=I)),
    "/login/token": ("POST", "none", {**_obj("device_code", device_code=S), "additionalProperties": False},
                     "The laptop's key, once somebody has let it in. Until then 400 with `error`: `authorization_pending`, `slow_down`, `access_denied` or `expired_token`. The key is a bearer key of this API that may no "
                     "more than the person who let it in", _obj("access_token token_type expires_in role", access_token=S, token_type=S, expires_in=I, role=S, id=S, name=S, by=S)),
    "/logout": ("POST", "read", {**_obj(), "additionalProperties": False}, "Ends the key that asks. Only one that a laptop was let in with", _obj("ended", ended=B)),
    "/events": ("GET", "read", [_count("limit", 100, 1000, "how many")], "The event journal. Newest first", _obj("events", events=_list(_obj("ts event", ts=S, event=S)))),
    "/doctor": ("GET", "read", [], "What the doctor finds. With the next step for each finding", _obj("findings", findings=_list(_obj("severity title", severity=S, title=S)))),
}


OPEN = (f"{BASE}/login", f"{BASE}/login/token")                    # before anybody is known (laptop.py)
ABOUT_ITSELF = tuple(BASE + x for x in ("/server", "/environments", "/me", "/logout", "/usage"))       # what a key limited to some apps may ask without naming one
KEY_ONLY = (f"{BASE}/app/apply", f"{BASE}/app/remove")             # root wants to see the key itself (apikeys.admin)


def health(e: dict) -> str:
    cs = [c for c in e.get("containers") or [] if isinstance(c, dict)]
    if not cs or not any(c.get("state") == "running" for c in cs):
        return "down"
    words = {str(c.get("health") or "healthy") if c.get("state") == "running" else "down" for c in cs}
    return "unhealthy" if words & {"unhealthy", "down"} else "starting" if "starting" in words else "healthy" if words == {"healthy"} else "unknown"


class Calls:
    """One method for each route: `/app/review` is `app_review`. `api`: Bridge's own adapter (console.Api)."""

    def __init__(self, p, api):
        self.p, self.api = p, api

    def server(self, q, who, meta):
        import appsettings
        ctx = self.api.ctx()
        return {"api": VERSION, "product": PRODUCT["name"], "version": self.p.VERSION, "instance": self.p.instance_identity(ctx.p)["name"], "domain": ctx.p["domain"], "mode": appsettings.write_mode(self.p, ctx)}

    def environments(self, q, who, meta):
        ctx, lim = self.api.ctx(), meta.get("apps")
        rows = [{"app": a["app"], "env": a["env"], "release": a["release"], "since": (ctx.active(a["app"], a["env"]) or {}).get("since"), "health": health(a),
                 "hosts": list(a.get("hosts") or []), "containers": len(a.get("containers") or [])} for a in self.p.status(ctx)["apps"]]
        return {"environments": [r for r in rows if not lim or r["app"] in lim]}

    def app(self, q, who, meta):
        import appfiles
        return appfiles.current(self.p, self.api.ctx(), q["app"])

    def app_review(self, q, who, meta):
        return self._root("app-review", q["app"], who, {"files": q["files"]})

    def app_apply(self, q, who, meta):
        return self._root("app-apply", q["app"], who, {"files": q["files"], "base": q["base"], "end": q.get("end") or [], "key": meta["key"]})

    def app_remove(self, q, who, meta):
        return self._root("app-remove", q["app"], who, {"confirm": q["confirm"], "key": meta["key"]})

    def _root(self, action, app, who, payload):
        import rootcall
        self.p.validate_target(app, "production")
        return rootcall.run(self.p, action, [app], who, payload)

    def progress(self, q, who, meta):
        d = self.api.ob_progress(q)
        d["done"] = d["done"] or d["result"] == "active" and not d["probe"]                      # a part that no visitor reaches: nothing to ask at its name
        return {**{k: d.get(k) for k in ("done", "result", "release", "stages")}, "approval": (d.get("pending") or {}).get("release"),
                "why": {k: v for k, v in (d.get("diagnosis") or {}).items() if k in ("title", "explanation", "actions")} or None}

    def releases(self, q, who, meta):
        ctx = self.api.ctx()
        self.p.validate_target(q["app"], q["env"])
        return {"active": (ctx.active(q["app"], q["env"]) or {}).get("release"),
                "history": [{k: h.get(k) for k in ("ts", "release", "result", "source", "reason") if h.get(k) is not None} for h in ctx.history(q["app"], q["env"])[-60:]]}

    def rollback(self, q, who, meta):
        return self.api.rollback({k: q.get(k) for k in ("app", "env", "confirm", "to")}, who)

    def approve(self, q, who, meta):
        return self.api.approve(q, who)

    def logs(self, q, who, meta):
        self.p.validate_target(q["app"], q["env"])
        if q.get("search") or q.get("since") or q.get("until"):
            import logsearch
            got = logsearch.search(self.p, self.api.ctx(), q["app"], q["env"], q.get("service"), text=q.get("search"), since=q.get("since"), until=q.get("until"), n=q["n"])
            return {k: got[k] for k in ("lines", "looked_at", "back_to", "complete", "why", "lost")}
        return {"lines": self.p.read_logs(self.api.ctx(), q["app"], q["env"], q.get("service"), q["n"])}

    def logs_follow(self, q, who, meta):
        import logfollow
        return logfollow.ask(self.p, self.api.ctx(), q["app"], q["env"], q.get("service"), q.get("after"), q["n"], q["wait"])

    def usage(self, q, who, meta):
        import usage
        try:
            return usage.asked(self.p, self.api.ctx(), q, meta.get("apps"))
        except usage.UsageError as e:
            raise ValueError(str(e)) from None

    def me(self, q, who, meta):
        lim = meta.get("apps") or {}
        return {"role": meta["role"], "limited": bool(lim), "apps": {a: r for a, r in lim.items() if a}, "name": meta.get("name"), "by": meta.get("by"), "expires": int(meta.get("exp") or 0)}

    def login(self, q, who, meta):
        return {**meta["laptops"].start(q["name"], q["role"], meta["address"]), "verification_uri": f"{meta['bridge']}/#/laptop"}

    def login_token(self, q, who, meta):
        return meta["laptops"].poll(q["device_code"])

    def logout(self, q, who, meta):
        if not meta.get("laptop"):
            raise ValueError("this is not the key of a laptop: one of `api-key` is revoked on the server, a session of Bridge ends in Bridge")
        return {"ended": bool(meta["laptops"].end(meta["laptop"], meta["by"]))}

    def events(self, q, who, meta):
        return {"events": self.p.read_events(self.api.ctx(), q["limit"])[::-1]}

    def doctor(self, q, who, meta):
        return {"findings": self.p.doctor_findings(self.api.ctx())}


# ------------------------------------------------------------------------------------------------ what is asked for
def wrong(schema: dict, v, where: str = "the body") -> str | None:
    """What is not as the schema says, or None: the part of JSON Schema that the table above uses."""
    kinds = schema.get("type")
    kinds = [kinds] if isinstance(kinds, str) else kinds
    is_a = {"string": lambda x: isinstance(x, str), "integer": lambda x: isinstance(x, int) and not isinstance(x, bool), "boolean": lambda x: isinstance(x, bool), "null": lambda x: x is None,
            "object": lambda x: isinstance(x, dict), "array": lambda x: isinstance(x, list)}
    if kinds and not any(is_a[k](v) for k in kinds):
        return f"{where} must be {' or '.join(kinds)}"
    if "enum" in schema and v not in schema["enum"]:
        return f"{where} must be one of {', '.join(schema['enum'])}"
    if isinstance(v, int) and not schema.get("minimum", v) <= v <= schema.get("maximum", v):
        return f"{where} must be {schema['minimum']} to {schema['maximum']}"
    if isinstance(v, list):
        return next((w for i, x in enumerate(v) if (w := wrong(schema.get("items", {}), x, f"{where}[{i}]"))), None)
    if isinstance(v, dict) and "object" in (kinds or ()):
        props, more = schema.get("properties", {}), schema.get("additionalProperties", True)
        if missing := [k for k in schema.get("required", []) if k not in v]:
            return f"{where} lacks {missing[0]!r}"
        for k, x in v.items():
            if k not in props and more is False:
                return f"{where} has {str(k)[:40]!r}, which is not known"
            if w := wrong(props.get(k, more if isinstance(more, dict) else {}), x, f"{where}: {k}"):
                return w
    return None


def _query(params: list, q: dict) -> tuple[dict, str | None]:
    known, out = {p[0]: p for p in params}, {}
    if more := sorted(set(q) - set(known)):
        return {}, f"the parameter {more[0][:40]!r} is not known"
    for name, schema, needed, _ in params:
        if name not in q:
            if needed:
                return {}, f"the parameter {name!r} is missing"
            if "default" in schema:
                out[name] = schema["default"]
            continue
        v = q[name]
        if schema["type"] == "integer":
            if not (v.isascii() and v.isdigit() and len(v) < 10):
                return {}, f"the parameter {name!r} must be a whole number"
            v = int(v)
        if w := wrong(schema, v, f"the parameter {name!r}"):
            return {}, w
        out[name] = v
    return out, None


def answer(p, api, method: str, path: str, query: dict, raw: str, meta: dict, who: str) -> tuple[int, object]:
    """(status, what is sent back). `meta`: who asks, already proven: role, and the apps it is limited to."""
    if path == f"{BASE}/openapi.json" and method == "GET":
        return 200, document()
    route = ROUTES.get(path.removeprefix(BASE)) if path.startswith(BASE + "/") else None
    if not route:
        return 404, {"error": "not found", "hint": f"GET {BASE}/openapi.json lists what there is"}
    how, role, shape = route[:3]
    if method != how:
        return 405, {"error": f"this one is asked for with {how}"}
    if how == "GET":
        q, why = _query(shape, query)
    else:
        try:
            q = json.loads(raw or "{}")
            json.dumps(q, ensure_ascii=False).encode()
        except (ValueError, RecursionError):
            return 400, {"error": "the body is no JSON"}
        why = wrong(shape, q)
    if why:
        return 400, {"error": why}
    if meta.get("apps") and path not in ABOUT_ITSELF:
        if "app" not in q:
            return 403, {"error": "this key is limited to some apps, and this is about the whole server"}
        if RANK.get(appscope.role_on(meta, q["app"]), 0) < RANK[role]:
            return 403, {"error": f"this needs the {role} role on {q['app']}"}
    elif RANK.get(meta.get("role"), 0) < RANK[role]:
        return 403, {"error": f"this needs the {role} role"}
    if path in KEY_ONLY and not meta.get("key"):
        return 403, {"error": "this is for a program with a key, not for a session of Bridge", "hint": f"sudo {PRODUCT['cli']} api-key add NAME --role admin"}
    return 200, getattr(Calls(p, api), path.removeprefix(BASE + "/").replace("/", "_"))(q, who, meta)


# ------------------------------------------------------------------------------------------------ the document
def document() -> dict:
    error = {"description": "why not", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}}
    paths = {}
    for path, (method, role, shape, what, gives) in ROUTES.items():
        op = {"operationId": path.strip("/").replace("/", "_"), "summary": what.split(". ")[0].removesuffix("."), "description": f"{what}. " + ("Asked without a key." if role == "none" else f"Role: {role}."), "x-role": role,
              **({"security": []} if role == "none" else {}),
              "responses": {"200": {"description": "done", "content": {"application/json": {"schema": gives}}}, "400": error, **({} if role == "none" else {"401": error, "403": error}),
                            **({"409": error} if method == "POST" else {})}}
        if method == "GET":
            op["parameters"] = [{"name": n, "in": "query", "required": needed, "schema": s, "description": d} for n, s, needed, d in shape]
        else:
            op["requestBody"] = {"required": True, "content": {"application/json": {"schema": shape}}}
        paths[path] = {method.lower(): op}
    return {"openapi": "3.1.0", "info": {"title": f"{PRODUCT['name']} API", "version": VERSION, "description": "Within version 1 fields are added and nothing is taken away. docs/api-v1.md has the rules and examples."},
            "servers": [{"url": BASE}], "security": [{"key": []}], "paths": paths,
            "components": {"securitySchemes": {"key": {"type": "http", "scheme": "bearer", "description": "from `pctl api-key add`"}},
                           "schemas": {"Error": _obj("error", error=S, hint=_or_null(S))}}}
