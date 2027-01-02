"""Web console API: a tiny, socket-activated HTTP server (stdlib only), split in two processes.

Security model (see docs/threat-model.md):
* privilege separation (review BR-07): an unprivileged front (paas-console.service, user paas-console,
  no capabilities, no access to tokens, keys, state or the Docker socket) parses HTTP and serves the
  static console; every API request goes as framed JSON to a root broker (paas-console-broker.service)
  on a unix socket that only the front's uid may use, and the broker makes every decision below
* listens on loopback only (systemd socket unit or `pctl console`); never exposed directly
* every request needs a bearer token from /run/paas/console/tokens.json (root-only); tokens are
  minted per role (read | deploy | admin) by `pctl console`, expire, and are compared in constant time;
  each mutation declares the role it needs (admin: integrations and app onboarding)
* Host header allow-list (DNS-rebinding defence), Origin check on mutations (CSRF defence),
  JSON-only mutations, strict CSP, no CORS, no-store caching
* all JSON passes through pctl.redact(); release specs never contain plaintext secrets
* mutations take the global pctl lock non-blockingly (409 when busy) and are audited with the token id
* exits after an idle period (socket activation restarts it on the next connection)
"""
from __future__ import annotations

import contextlib
import hmac
import json
import os
import re
import secrets
import shutil
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import arrivals

STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/github-callback": ("index.html", "text/html; charset=utf-8"),   # GitHub App manifest + install redirects
          "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/flows.js": ("flows.js", "text/javascript; charset=utf-8"),
          "/machine.js": ("machine.js", "text/javascript; charset=utf-8"),
          "/pages.js": ("pages.js", "text/javascript; charset=utf-8"),
          "/ask.js": ("ask.js", "text/javascript; charset=utf-8"),
          "/app.css": ("app.css", "text/css; charset=utf-8"),
          "/icon.svg": ("icon.svg", "image/svg+xml"),
          "/pctl.py": ("pctl.py", "text/x-python; charset=utf-8"),               # for a laptop (docs/laptop.md)
          "/people.js": ("people.js", "text/javascript; charset=utf-8"),
          "/sso/callback": ("index.html", "text/html; charset=utf-8"),          # single sign-on comes back here
          "/bridge-sans.woff2": ("bridge-sans.woff2", "font/woff2")}   # Inter, OFL (bridge-sans.OFL.txt)
# form-action allows exactly one target: the GitHub App manifest flow posts a form to github.com
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action https://github.com")
RANK = {"read": 1, "deploy": 2, "admin": 3}
TOKEN_TTL = 12 * 3600


def token_file(run_dir: Path) -> Path:
    return run_dir / "console" / "tokens.json"


def mint_token(run_dir: Path, role: str, ttl: int = TOKEN_TTL, email: str | None = None,
               device: str | None = None, web: bool = False, user: str | None = None) -> str:
    assert role in ("read", "deploy", "admin")
    import redaction
    import safefs     # root's side only: the front runs as `python3 -I console.py` and imports the stdlib alone
    path = token_file(run_dir)
    # The run tree is the broker's to write, and root mints sessions too (`pctl console`): the directory is reached
    # without following a link (0.23 up to A-BROKER-UID step 3 ran chmod 0700 by name on it, so a link left there
    # made root's next `pctl console` chmod any directory, /etc or /usr, to 0700: R11-9), and the file is written by
    # safefs
    os.close(safefs.open_dir(path.parent, {Path(run_dir)}))
    with safefs.dir_lock(path.with_suffix(".lock")):           # one writer at a time (review BR-09); no link
        data = {}
        with contextlib.suppress(OSError, ValueError):
            data = {k: v for k, v in safefs.load_json(path).items() if v["exp"] > time.time()}   # no link
        if email or device:   # reuse a live session for the same identity and role instead of piling up tokens (BR-08)
            for k, v in data.items():
                if (v.get("email"), v.get("device"), v.get("user")) == (email, device, user) and v["role"] == role \
                        and v["exp"] - time.time() > 600:
                    return k
        tok = redaction.token()
        tid = secrets.token_hex(4)
        data[tok] = {"role": role, "exp": time.time() + ttl, "id": tid, "created": int(time.time()),
                     **({"email": email} if email else {}),
                     **({"device": device} if device else {}), **({"web": True} if web else {}),
                     **({"user": user} if user else {})}
        safefs.write_atomic(path, json.dumps(data), {Path(run_dir)}, mode=0o600)
        return tok


def session_via(v: dict) -> str:
    """How a session was opened: web sign-in, a WireGuard device, Cloudflare Access, or a link printed over SSH."""
    return "web" if v.get("web") else "wireguard" if v.get("device") else "access" if v.get("email") else "ssh"


def list_tokens(run_dir: Path) -> list[dict]:
    with contextlib.suppress(OSError, ValueError):
        return [{"id": v["id"], "role": v["role"], "email": v.get("email"), "device": v.get("device"),
                 "web": bool(v.get("web")), "expires": int(v["exp"]), "created": v.get("created"),
                 "via": session_via(v), "user": v.get("user") or ("owner" if v.get("web") else None)}
                for v in json.loads(token_file(run_dir).read_text()).values() if v["exp"] > time.time()]
    return []


def revoke_tokens(run_dir: Path, tid: str) -> int:
    return _end_sessions(run_dir, lambda sid: tid in ("all", sid))


def _end_sessions(run_dir: Path, ends) -> int:
    import safefs     # root's side only
    path = token_file(run_dir)
    with safefs.dir_lock(path.with_suffix(".lock")):
        with contextlib.suppress(OSError, ValueError):
            data = safefs.load_json(path)           # root rewrites what it read: no link
            kept = {k: v for k, v in data.items() if not ends(v["id"])}
            safefs.write_atomic(path, json.dumps(kept), {Path(run_dir)}, mode=0o600)
            return len(data) - len(kept)
    return 0


def revoke_others(run_dir: Path, keep: str) -> int:
    """End every session except `keep` (the one asking)."""
    return _end_sessions(run_dir, lambda sid: sid != keep)


def check_token(run_dir: Path, presented: str) -> dict | None:
    try:
        data = json.loads(token_file(run_dir).read_text())
    except (OSError, ValueError):
        return None
    for tok, meta in data.items():
        if hmac.compare_digest(tok.encode(), presented.encode()) and meta["exp"] > time.time():
            return meta
    return None


class Api:
    """Pure-ish adapter between HTTP and pctl functions (pctl module passed in)."""

    def __init__(self, pctl, intel):
        import product
        self.p, self.i, self._product = pctl, intel, product

    def ctx(self):
        return self.p.Ctx()

    def overview(self, q):
        ctx = self.ctx()
        st = self.p.status(ctx)
        cap = self.p.capacity(ctx, st)
        events = with_words(self.p.read_events(ctx, 40))
        findings = self.p.doctor_findings(ctx, st=st, cap=cap, fast=True)
        import standbycare
        import standbyrole
        pair = standbycare.role(self.p, ctx)
        waits = pair.get("standby") or {}
        apps: dict[str, dict] = {}
        for a in st["apps"]:
            apps.setdefault(a["app"], {"name": a["app"], "envs": []})["envs"].append(a)
        for app in self.p.list_apps(ctx.repo) if ctx.repo.exists() else []:
            apps.setdefault(app, {"name": app, "envs": []})
        return {"servers": self._others(ctx), "host": st["host"], "proxy": st["proxy"], "switching": st.get("switching"), "automation": st.get("automation"), "ts": st["ts"], "apps": sorted(apps.values(), key=lambda x: x["name"]),
                "capacity": cap, "events": events, "findings": findings,
                "last_reconcile": self.p.read_json(ctx.state / "last_reconcile.json"),
                # what Git asks for and nothing serves (envstate.py): beside the apps, never left out of them
                "not_serving": [{**{k: r.get(k) for k in ("app", "env", "state", "said", "next")},
                                 "failed": (r.get("failure") or {}).get("title")} for r in st.get("not_serving") or []],
                "stories": self.i.stories(self.p.read_events(ctx, 400), 10) if self.i else [],
                "path": self.p.cached(ctx, "request_path", 15, lambda: self.p.request_path(ctx), stale=300),
                "platform": {"version": self.p.VERSION, "domain": ctx.p["domain"], "signed_commits": ctx.p["require_signed_commits"],
                             "product": self._product.public(), "instance": self._product.instance(ctx.p)},
                # a server that waits to take over from another one: what its first page says in place of the apps
                **({"standby": {"headline": standbyrole.headline(waits), "steps": standbyrole.steps(waits), "ended": bool(waits.get("ended")),
                                "not_covered": waits.get("not_covered") or []}} if pair.get("waiting") else {})}

    def _others(self, ctx) -> int:
        import servers
        with contextlib.suppress(self.p.PctlError):                   # its own page says what is wrong with the list
            return len(servers.conf(self.p, ctx))
        return 1

    def deployments(self, q):
        """Push-to-deploy at a glance: each connected repository, its branch head on the way through build, CI and
        each environment, the approval waiting (if any) and the last deploys of every environment."""
        ctx = self.ctx()
        import autodeploy as ad
        import holds
        st = ad.status(self.p, ctx)
        for a in st.get("apps") or []:
            envs = a.setdefault("envs", {}) or {}
            a["envs"] = envs
            for env in a.get("envs_order") or list(envs):
                e = envs.setdefault(env, {})
                with contextlib.suppress(Exception):
                    pend = holds.pending(self.p, ctx, a["app"], env)
                    if pend:
                        e["pending"] = {k: pend.get(k) for k in ("release", "reasons", "ts")}
                    act = ctx.active(a["app"], env) or {}
                    e["active"] = {k: act.get(k) for k in ("release", "since", "source")} if act else None
                    if act and e.get("release") and act.get("release") != e["release"] and a.get("digest"):
                        # the same image with other configuration (a secret, a variable, resources changed in
                        # the state repository): the code delivered is what serves
                        spec = self.p.read_json(ctx.release_dir(a["app"], env, act["release"]) / "spec.json") or {}
                        imgs = [str(s.get("image", "")) for s in ((spec.get("compose") or {}).get("services") or {}).values()]
                        e["config_only"] = any(a["digest"] in i for i in imgs)
                    e["history"] = [{k: h.get(k) for k in ("ts", "release", "result", "source", "reason", "seconds",
                                                           "risk", "stage")}
                                    for h in ctx.history(a["app"], env)[-8:]][::-1]
        return st

    def app(self, q):
        import holds
        ctx = self.ctx()
        app, env = q["app"], q["env"]
        self.p.validate_target(app, env)
        # a release's measurement keeps its schema items (8 hex characters each, up to 2,000 per database) for the
        # expansion check: the page needs the sections and ledgers only
        hist = [{**h, "data": {b: {k: v for k, v in d.items() if k != "items"} if isinstance(d, dict) else d
                               for b, d in h["data"].items()}} if isinstance(h.get("data"), dict) else h
                for h in ctx.history(app, env)[-60:]]
        releases = {}
        for rid in dict.fromkeys(r["release"] for r in hist):
            spec = self.p.read_json(ctx.release_dir(app, env, rid) / "spec.json")
            if spec:
                releases[rid] = self.p.public_release(spec)
        st = self.p.status(ctx)
        cur = next((a for a in st["apps"] if a["app"] == app and a["env"] == env), None)
        act = ctx.active(app, env)
        # the settings view: how each hostname answers from outside (the last outside check), and how many
        # sealed values the live release got (its deploy event counts them; the names and values stay sealed)
        ext = {r["host"]: r for r in (self.p.read_json(ctx.state / "external.json", {}) or {}).get("results") or []
               if isinstance(r, dict) and r.get("host")}
        hosts = (cur or {}).get("hosts") or []
        outside = [{k: ext[h].get(k) for k in ("host", "ok", "status", "cert_days", "ms", "problems", "ts")}
                   for h in hosts if h in ext]
        sealed = scale = promise = None
        if act:
            import objectives
            import scaling
            spec = self.p.read_json(ctx.release_dir(app, env, act["release"]) / "spec.json")
            scale, promise = scaling.row(ctx, spec), objectives.row(self.p, ctx, spec)
            sealed = next((e.get("secrets") for e in reversed(self.p.read_events(ctx, 3000))
                           if e.get("event") == "deploy.succeeded" and e.get("release") == act.get("release")), None)
        return {"app": app, "env": env, "active": act, "history": hist, "releases": releases,
                "status": cur, "pending": holds.pending(self.p, ctx, app, env), "envs": sorted({e for a, e in self.p.all_active(ctx) if a == app}),
                "absent": next((r for r in st.get("not_serving") or [] if r["app"] == app and r["env"] == env), None),
                "outside": outside, "secrets_count": sealed, **({"scaling": scale} if scale else {}), **({"objective": promise} if promise else {}),
                "rollback": holds.way_back(self.p, ctx, app, env) if act else None}

    def diff(self, q):
        ctx = self.ctx()
        app, env = q["app"], q["env"]
        self.p.validate_target(app, env)
        a, b = (self.p.load_release(ctx, app, env, q[k]) for k in ("from", "to"))
        d = self.i.release_diff(self.p.public_release(a), self.p.public_release(b))
        if q.get("back"):                                        # asked by the rollback dialog
            import hostclaims
            d = hostclaims.going_back(self.p, ctx, b, d)
        import datastate
        if not any((x or {}).get("database") for x in ((b.get("meta") or {}).get("bindings") or {}).values()):
            import epochs
            left = self.p.releases_left(ctx, app, env, q["to"])                                      # going back to `to`
            said = epochs.compare({}, b, left)          # the mark is root's; what the releases declare is here to read
            d["unseen"] = [] if said and said["ok"] else [said["said"]] if said else datastate.unseen_data(b, left)
        return d

    def logs(self, q):
        ctx = self.ctx()
        app, env = q["app"], q["env"]
        self.p.validate_target(app, env)
        n = count(q, "n", 200, 1000)
        if q.get("q") or q.get("since") or q.get("until"):
            import logsearch
            return logsearch.search(self.p, ctx, app, env, q.get("service"), text=q.get("q"), since=q.get("since"), until=q.get("until"), n=n)
        return {"lines": self.p.read_logs(ctx, app, env, q.get("service"), n)}

    def build_log(self, q):
        """The log of an app's latest build on this server (or of q["sha"]), its tail, redacted."""
        ctx = self.ctx()
        app = q["app"]
        if not self.p.NAME_RE.match(app):
            raise self.p.PctlError(f"invalid app name {app!r}")
        import builder
        recs = builder.records(ctx, app)
        sha = q.get("sha") or ""
        rec = next((r for r in recs if not sha or str(r.get("sha", "")).startswith(sha)), None)
        q_ = builder.queued(ctx, app)
        text = ""
        if q_ and q_.get("started") and not sha:        # the build running now: its log is the newest file
            logs = sorted((builder.Paths(ctx).logs / app).glob(f"{q_['commit'][:12]}-*.log"))
            if logs:
                with contextlib.suppress(OSError):
                    text = logs[-1].read_text(errors="replace")
        elif rec:
            with contextlib.suppress(OSError):
                text = Path(rec["log"]).read_text(errors="replace")
        return {"app": app, "running": bool(q_ and q_.get("started")) and not sha,
                "build": {k: rec.get(k) for k in ("id", "sha", "state", "at", "seconds", "detail", "steps", "size", "isolation", "on")}
                if rec else None,
                "log": self.p.redact(text[-96 * 1024:])}

    def events(self, q):
        return {"events": with_words(self.p.read_events(self.ctx(), count(q, "limit", 200, 2000)))}

    def guide(self, q):
        """Getting started (pctl/guide.py), for the overview until a new installation has what it needs."""
        import guide
        ctx = self.ctx()
        return guide.steps(self.p, ctx, ctx.conf_path)

    def doctor(self, q):
        return {"findings": self.p.doctor_findings(self.ctx())}

    def signals(self, q):
        ctx = self.ctx()
        app, env = q["app"], q["env"]
        self.p.validate_target(app, env)
        return self.p.signals_data(ctx, app, env, count(q, "minutes", 60, 1440))

    def traffic(self, q):
        """Requests per minute for every app environment over the last minutes (the live picture on the overview)."""
        return self.p.traffic_data(self.ctx(), count(q, "minutes", 30, 180))

    def metrics(self, q):
        """Resource history: the host (CPU, memory, disk, load) or one app environment (CPU, memory) over a range."""
        import metrics
        import samples
        ctx = self.ctx()
        scope, rng = q.get("scope", "host"), q.get("range", "24h")
        if rng not in metrics.RANGES:
            raise self.p.PctlError(f"range must be one of {', '.join(metrics.RANGES)}")
        if scope == "host":
            limits = metrics.host_limits()
            limits["memory_budget"] = self.p.parse_size(ctx.p["memory_budget"])
        else:
            app, _, env = scope.partition("/")
            self.p.validate_target(app, env)
            limits = {}
            act = ctx.active(app, env)
            spec = self.p.read_json(ctx.release_dir(app, env, act["release"]) / "spec.json") if act else None
            if spec:
                import copycount
                n = copycount.now(self.p, copycount.with_copies(ctx, spec))
                limits = {"memory": self.p.services_memory(spec["compose"], spec["env_config"], n),
                          "cpus": float(spec["env_config"].get("cpus") or 0) * (max(1, len(spec["compose"].get("services", {}))) + n - 1)}
        return {**metrics.series(samples.db_path(ctx), scope, rng), "limits": limits}

    def rollback(self, body, who):
        """Root does the rollback, in its own unit (rootcall.py): the broker checks the person and the confirmation."""
        import rootcall
        app, env = body["app"], body["env"]
        self.p.validate_target(app, env)
        if body.get("confirm") != f"{app}/{env}":
            raise self.p.PctlError("type the app/environment to confirm")
        to = body.get("to") or None
        if to is not None and not (isinstance(to, str) and re.fullmatch(rootcall.RID, to)):
            raise self.p.PctlError("invalid release id")
        return {"result": rootcall.run(self.p, "rollback", [app, env], who, to=to,
                                       schema_changed_ok=bool(body.get("schema_changed_ok")))}

    def servers(self, q):
        """The other servers of this Bridge as each said last (servers.py); root asks them, the broker reads what it kept."""
        import servers
        return {"servers": servers.known(self.p, self.ctx())}

    # asks the other servers how they are ("look"), or one of them for a change: root asks, and that server decides (docs/servers.md)
    def servers_act(self, body, who):
        import rootcall
        name, app, env, do, rid = (body.get(k) or "" for k in ("server", "app", "env", "action", "release"))
        if do != "look" and body.get("confirm") != f"{name}/{app}/{env}":
            raise self.p.PctlError("type the server/app/environment to confirm")
        return rootcall.run(self.p, f"server-{do}", [] if do == "look" else [name, app, env, *([rid] if do == "approve" else [])], who, to=rid, schema_changed_ok=body.get("schema_changed_ok"))

    # ------------------------------------------------------------ Ask Bridge (pctl/ask.py)
    def _ask(self):
        import ask
        if not hasattr(self, "_conversations"):
            self._conversations = ask.Conversations(self.p)
        return ask, self._conversations

    def ask_start(self, body, who):
        ask, conv = self._ask()
        try:
            return conv.start(body.get("q") or "", body.get("history"), who)
        except ask.AskError as e:
            raise self.p.PctlError(str(e)) from e

    def ask_poll(self, q):
        ask, conv = self._ask()
        try:
            return conv.get(q.get("id", ""))
        except ask.AskError as e:
            raise self.p.PctlError(str(e)) from e

    def ask_status(self, q):
        ask, _ = self._ask()
        return ask.status(self.ctx())

    def ask_engine(self, body, who):
        ask, _ = self._ask()
        try:
            return ask.set_engine(self.ctx(), body.get("engine") or "", who)
        except ask.AskError as e:
            raise self.p.PctlError(str(e)) from e

    def actions(self, q):
        """Changes an agent (Ask Bridge, an MCP client) prepared and a person still has to confirm."""
        return {"actions": self.p.list_actions(self.ctx()), "ttl_s": self.p.ACTION_TTL}

    def action_confirm(self, body, who):
        import rootcall                 # what it asks for (a rollback) runs as root, in its own unit
        aid = body.get("id") or ""
        if aid not in [a["id"] for a in self.p.list_actions(self.ctx())]:
            raise self.p.PctlError("this request has expired or was already handled")
        return rootcall.run(self.p, "confirm", [aid], who)

    def action_dismiss(self, body, who):
        ctx = self.ctx()
        aid = body.get("id") or ""
        if not re.fullmatch(r"[0-9a-f]{10}", aid):
            raise self.p.PctlError("invalid action id")
        (ctx.state / "actions" / f"{aid}.json").unlink(missing_ok=True)
        ctx.event("action.dismissed", id=aid, by=who)
        return {"dismissed": aid}

    # ------------------------------------------------------------ the machine and its network
    def machine(self, q):
        """What the platform measured about the machine it runs on, how it has held since, and the
        per-family network (both from caches the root timers keep; the console itself measures nothing)."""
        ctx = self.ctx()
        st = ctx.state
        hist = []
        if (st / "host-history.jsonl").exists():
            for line in (st / "host-history.jsonl").read_text().splitlines()[-120:]:
                with contextlib.suppress(json.JSONDecodeError):
                    hist.append(json.loads(line))
        events = [e for e in self.p.read_events(ctx, 2000) if str(e.get("msg", "")).startswith(("host.", "network."))][-12:]
        return {"profile": self.p.read_json(st / "host-profile.json", None),
                "drift": self.p.read_json(st / "host-drift.json", None), "history": hist,
                "network": self.p.read_json(st / "network.json", None), "events": events,
                "memory_budget": self.p.parse_size(ctx.p["memory_budget"]),
                "booted": round(time.time() - float(Path("/proc/uptime").read_text().split()[0]))}

    # ------------------------------------------------------------ stateful services
    def services(self, q):
        import services as sv
        ctx = self.ctx()
        out = []
        allsvc = sv.all_services(ctx)
        # each health check is a few Docker calls and one query per database: run them side by side, and answer
        # from the last result (refreshed in the background) once one exists
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=6) as pool:
            healths = dict(zip([x["name"] for x in allsvc], pool.map(
                lambda n: self.p.cached(ctx, f"svc_health_{n}", 60, lambda: sv.health(self.p, ctx, n), stale=900),
                [x["name"] for x in allsvc])))
        for svc in allsvc:
            h = healths[svc["name"]]
            try:
                man = sv.last_backup_manifest(ctx, svc["name"]) or {}
            except sv.ServiceError:
                man = {}
            drills = sv.state_dir(ctx) / svc["name"] / "drills.jsonl"
            last_drill = None
            if drills.exists():
                for line in drills.read_text().splitlines()[-5:]:
                    with contextlib.suppress(ValueError):                # a line that a full disk cut off
                        last_drill = json.loads(line)
            out.append({**{k: svc.get(k) for k in ("name", "kind", "version", "memory", "ip", "created", "protected", "mode", "stopped")},
                        "archives": bool((svc.get("pitr") or {}).get("on")), "health": h, "backup": {k: man.get(k) for k in ("ts", "ok", "seconds")} | {
                            "bytes": sum(i.get("bytes", 0) for i in man.get("items", [])),
                            "databases": [i.get("database") for i in man.get("items", [])]} if man else None,
                        "drill": last_drill})
        budget = self.p.parse_size(ctx.p["memory_budget"])
        return {"services": out, "catalog": {k: {"version": v["version"], "default_memory": v["default_memory"],
                                                  "min_memory": v["min_memory"]} for k, v in sv.CATALOG.items()},
                "memory": {"budget": budget, "committed": self.p.committed_memory(ctx)}}

    # creating a service, its backup and its restore drill start containers and read the backups: root does them
    # in its own unit (rootcall.py); the broker checks the request and asks
    def _svc_name(self, body) -> str:
        import services as sv
        name = str(body.get("name") or "")
        if not sv.NAME_RE.match(name):
            raise self.p.PctlError("service names: lowercase letters, digits and '-', starting with a letter")
        return name

    def svc_create(self, body, who):
        import rootcall
        import services as sv
        kind, name, memory = str(body.get("kind") or ""), self._svc_name(body), str(body.get("memory") or "")
        if kind not in sv.CATALOG:
            raise self.p.PctlError(f"unknown kind {kind[:40]!r} (supported: {', '.join(sv.CATALOG)})")
        if memory and not re.fullmatch(rootcall.SIZE, memory):
            raise self.p.PctlError(f"invalid size: {memory[:40]!r}")
        return rootcall.run(self.p, "service-create", [kind, name], who, memory=memory or None)

    def svc_backup(self, body, who):
        import readmodels
        import rootcall
        ctx, name = self.ctx(), self._svc_name(body)
        r = rootcall.run(self.p, "service-backup", [name], who)
        with contextlib.suppress(OSError):             # what the page shows next is asked anew (by its GET: this request only asks root)
            readmodels.cache_file(ctx, f"svc_health_{name}").unlink()
        return r

    def svc_drill(self, body, who):
        import rootcall
        return rootcall.run(self.p, "service-drill", [self._svc_name(body)], who)

    # ------------------------------------------------------------ integration center
    def _ig(self):
        import integrations
        return integrations

    def integrations(self, q):
        ctx = self.ctx()
        return self._ig().overview(ctx, self.p.backups_judged(ctx))

    def ig_connect(self, body, who):
        import ask
        ctx, pid = self.ctx(), body["provider"]
        return ask.connected(ctx, pid, self._ig().connect(self.p, ctx, pid, body.get("fields") or {}, who))

    def ig_check(self, body, who):
        return self._ig().check(self.p, self.ctx(), body["provider"])

    def ig_disconnect(self, body, who):
        if body.get("confirm") != body.get("provider"):
            raise self.p.PctlError("type the provider id to confirm")
        return self._ig().disconnect(self.ctx(), body["provider"], who)

    def backup(self, body, who):
        import rootcall
        act = body.get("action")
        if act not in ("run", "verify"):
            raise self.p.PctlError("unknown backup action")
        return rootcall.run(self.p, f"backup-{act}", [], who)          # root's unit runs restic, not the broker

    def vault(self, body, who):
        import vault
        act = body.get("action")
        ctx = self.ctx()
        try:
            if act == "push":                                 # reads the whole repository: root's unit
                import rootcall
                return rootcall.run(self.p, "vault-push", [], who)
            if act == "check":
                return vault.check(self.p, ctx, full=False)
            if act == "proof":
                return vault.record_proof(self.p, ctx, body.get("proof") or "", who)
            if act == "cleanup_done":
                return vault.cleanup_done(ctx, body.get("gen") or "all")
            if act == "cleanup_delete":                       # the owner's explicit decision, one generation
                with self.p.locked(ctx, "vault", blocking=False):
                    return vault.cleanup_delete(self.p, ctx, body.get("gen") or "", who)
            if act == "challenge_verify":
                return vault.challenge_verify(ctx, body.get("code") or "", who)
        except BlockingIOError:
            raise self.p.PctlError("a vault push is already running")
        except (vault.VaultError, vault.vr.VaultError) as e:
            raise self.p.PctlError(str(e))
        raise self.p.PctlError("unknown vault action")

    def domain(self, body, who):
        act, ctx = body.get("action"), self.ctx()
        if act not in ("plan", "apply", "verify"):
            raise self.p.PctlError("unknown domain action")
        if act == "apply" and (not body.get("domain") or body.get("confirm") != body.get("domain")):
            raise self.p.PctlError("type the domain to confirm")
        prev = self.p.edge_state(ctx).get("emails")
        want = sorted({e.strip().lower() for e in body.get("emails") or []})
        if act == "apply" and prev and want and want != sorted(prev):
            raise self.p.PctlError("changing who may log in is owner configuration: run `pctl domain apply --email ...` on the host")
        with self.p.locked(ctx, "domain", blocking=False):
            return self.p.domain_action(ctx, act, body.get("domain"), body.get("emails") or [], who)

    def ig_verify_lock(self, body, who):
        """Root proves the lock with backup.env's key in its own unit (Bridge keeps no key to the bucket since 0.24,
        B-BACKUP); Bridge adds whether its Cloudflare token could change the bucket's lock rules."""
        import rootcall
        ig = self._ig()
        rec = (rootcall.run(self.p, "backup-verify-lock", [], who) or {}).get("lock")
        if not rec:
            return {"caps": {"lock": {"state": "missing", "detail": "nothing to verify: backup.env does not send the "
                                      "backups to monthly repositories on R2 or on S3 with Object Lock (backup-restore.md)"}}}
        un = ig.unlock_check(self.p, self.ctx(), {"provider": "Cloudflare R2", "endpoint": rec.get("endpoint"),
                                                  "bucket": rec.get("bucket")})
        if un.get("unlockable"):
            return {"caps": {"lock": {"state": "missing", "unlockable": True, "epoch": rec.get("epoch"),
                                      "detail": "the Cloudflare token on this host can change the bucket's lock rules: "
                                                "remove R2 admin rights from it (or keep backups in a separate account)"}}}
        return {"caps": {"lock": {k: rec.get(k) for k in ("state", "detail", "epoch")}}}

    def ig_github_start(self, body, who):
        """Manifest + one-time state for the browser's form POST to GitHub (valid 1 h, single use)."""
        ctx = self.ctx()
        origin = str(body.get("origin", ""))
        host = origin.split("://", 1)[-1]
        if not (host_allowed(host, set()) or host in {h_.lower() for h_ in self.p.edge_state(ctx).get("console", {}).get("console_hosts", [])}):
            raise self.p.PctlError("the GitHub callback must point back to this console")
        inst = self._product.instance(ctx.p)
        manifest = self._ig().github_manifest(origin, inst["id"], inst["name"])
        import redaction
        state = redaction.token(24)
        path = ctx.run / "console" / "github-state.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp"); tmp.write_text(json.dumps({"state": state, "exp": time.time() + 3600}))
        os.chmod(tmp, 0o600); os.replace(tmp, path)
        org = body.get("org") or ""
        if org and not re.fullmatch(r"[A-Za-z0-9-]{1,39}", org):
            raise self.p.PctlError("invalid organization name")
        url = (f"https://github.com/organizations/{org}/settings/apps/new" if org else "https://github.com/settings/apps/new")
        return {"action": f"{url}?state={state}", "manifest": json.dumps(manifest)}

    def ig_github_finish(self, body, who):
        ctx = self.ctx()
        path = ctx.run / "console" / "github-state.json"
        try:
            st = json.loads(path.read_text())
        except (OSError, ValueError):
            st = {}
        path.unlink(missing_ok=True)                                   # single use
        if not st or st["exp"] < time.time() or not hmac.compare_digest(st["state"], str(body.get("state", ""))):
            raise self.p.PctlError("this GitHub link expired or did not start here - start again from Integrations")
        ig = self._ig()
        return ig.connect(self.p, ctx, "github", ig.github_exchange(str(body.get("code", ""))), who)

    # ------------------------------------------------------------ repositories
    def repo_connect(self, body, who):
        """One step of connecting a repository (admin): the app's deploy key, the host's key to compare, then a
        read with ls-remote. Nothing about the app changes until it is launched."""
        import gitrepo
        ctx = self.ctx()
        app, url = str(body.get("app", "")), str(body.get("url", ""))
        if not self.p.NAME_RE.match(app):
            raise self.p.PctlError("app name: lowercase letters, digits and '-', starting with a letter (max 31)")
        try:
            r = gitrepo.inspect(ctx, app, url, body.get("fingerprint") or None)
        except gitrepo.RepoError as e:
            raise self.p.PctlError(str(e))
        if r.get("key", {}).get("made"):
            ctx.event("repo.key_made", app=app, fingerprint=r["key"]["fingerprint"], by=who)
        if r.get("trusted"):
            ctx.event("repo.host_trusted", host=r["trusted"]["host"], fingerprints=r["trusted"]["fingerprints"],
                      how=r["trusted"]["how"], by=who)
        return r

    # ------------------------------------------------------------ onboarding
    def ob_analyze(self, body, who):
        """Clone a public repository into a private temp dir, analyse it statically, delete it.
        The analysis is kept for an hour (tmpfs) so the proposal can refer to it by id."""
        import onboarding as ob
        ctx = self.ctx()
        src = body.get("source") or {}
        if src.get("type") == "catalog":    # a ready-made app: nothing to clone, its entry is the analysis
            import catalog
            try:
                a = catalog.analysis(catalog.entry(str(src.get("id", ""))))
            except catalog.CatalogError as e:
                raise self.p.PctlError(str(e))
            a = self._keep_analysis(ctx, a, {"catalog": a["catalog"]["id"]})
            ctx.event("onboarding.analyzed", source=f"catalog:{a['catalog']['id']}", framework="catalog", by=who)
            return a
        if src.get("type") == "path":       # test VM only: directories under an allow-listed prefix, copied first
            allowed = [str(p_) for p_ in (ctx.p.get("onboarding_local_paths") or [])]
            path = os.path.realpath(str(src.get("path", "")))
            if not allowed or not any(path.startswith(a.rstrip("/") + "/") for a in allowed) or not os.path.isdir(path):
                raise self.p.PctlError("local paths are only allowed in the test VM (platform.onboarding_local_paths)")
            import shutil, tempfile
            base = Path(tempfile.mkdtemp(prefix="paas-import-")); root = base / "src"
            shutil.copytree(path, root, symlinks=True, ignore=shutil.ignore_patterns("node_modules", ".next", ".git"))
            src["url"] = f"path:{path}"
        elif src.get("type") == "url":
            url, app = str(src.get("url", "")), str(src.get("app", "") or "")
            try:
                if re.match(r"^(ssh://|[A-Za-z0-9_][A-Za-z0-9._-]*@)", url):     # private: the app's deploy key
                    if not self.p.NAME_RE.match(app):
                        raise self.p.PctlError("a private repository needs the app's name first (its deploy key)")
                    root = ob.fetch_private_repo(ctx, app, url, str(src.get("ref", "") or ""))
                else:
                    root = ob.fetch_public_repo(url, str(src.get("ref", "") or ""))
            except ob.SourceError as e:
                raise self.p.PctlError(str(e))
        else:
            raise self.p.PctlError("supported sources: a repository address (https for a public one, SSH with a deploy "
                                   "key for a private one) or a ready-made app")
        try:
            sub = str(src.get("subdir", "") or "").strip("/")
            if sub and (not re.fullmatch(r"[\w./-]{1,200}", sub) or ".." in sub.split("/")):
                raise self.p.PctlError("invalid sub-directory")
            target = (root / sub) if sub else root
            if not target.is_dir() or target.is_symlink():
                raise self.p.PctlError(f"{sub or '/'}: no such directory in the repository")
            monorepo = [str(p.parent.relative_to(root)) for p in sorted(root.glob("*/*/package.json"))[:12] + sorted(root.glob("*/package.json"))[:12]
                        if "node_modules" not in str(p)] if not (target / "package.json").exists() else []
            a = ob.analyze(target)
            if src.get("type") == "url":            # a build on this server needs the branch, and a Dockerfile or a recipe
                a["build_source"] = ob.build_source(str(src["url"]), ob.clone_branch(root), sub, a["dockerfile"],
                                                    a.get("recipe"), app or None)
                a["left_out"] = ob.left_out(root)
        finally:
            ob.cleanup(root)
        if a.get("build_source"):
            a["server_builds"] = ob.server_builds(ctx)
        a = self._keep_analysis(ctx, a, {"url": src["url"], "ref": src.get("ref") or "", "subdir": sub}, monorepo)
        ctx.event("onboarding.analyzed", source=src["url"], framework=a["framework"], by=who)
        return a

    @staticmethod
    def _keep_analysis(ctx, a: dict, source: dict, candidates: list | None = None) -> dict:
        """Kept for an hour (tmpfs) so the proposal and the launch refer to it by id."""
        aid = secrets.token_hex(8)
        d = ctx.run / "onboarding"; d.mkdir(parents=True, exist_ok=True); os.chmod(d, 0o700)
        for old in d.glob("*.json"):
            if time.time() - old.stat().st_mtime > 3600:
                old.unlink(missing_ok=True)
        a.update(id=aid, source=source, candidates=candidates or [])
        (d / f"{aid}.json").write_text(json.dumps(a))
        return a

    def catalog(self, q):
        import catalog
        try:
            return catalog.status(self.ctx())
        except catalog.CatalogError as e:          # a clear answer for Bridge, never a bare 500
            raise self.p.PctlError(str(e)) from e

    def catalog_fetch(self, body, who):
        """Start the verified copy of a ready-made app's image in the background (it can take minutes); Bridge
        follows it through GET /api/catalog."""
        import catalog
        ctx = self.ctx()
        try:
            e = catalog.entry(str(body.get("id", "")))
        except catalog.CatalogError as err:
            raise self.p.PctlError(str(err)) from err
        if catalog.here(ctx, e):
            return {"id": e["id"], "state": "ready"}
        if catalog.record(ctx, e["id"]).get("state") == "fetching" and \
                time.time() - float(catalog.record(ctx, e["id"]).get("t", 0)) < 3600:
            return {"id": e["id"], "state": "fetching"}
        unit = f"paas-catalog-{e['id']}-{secrets.token_hex(3)}"
        # recorded before the unit starts, so Bridge's next look already sees it (the unit takes a moment to save its own)
        catalog._save(ctx, e["id"], {"state": "fetching", "t": time.time(), "digest": e["digest"], "progress": "starting",
                                     "unit": unit})
        try:
            self.p.run(["systemd-run", f"--unit={unit}", "--collect", "--quiet", "--description", f"fetch {e['title']}",
                        shutil.which("pctl") or "/usr/local/sbin/pctl", "catalog", "fetch", e["id"]])
        except Exception as err:
            catalog._save(ctx, e["id"], {"state": "failed", "t": time.time(), "digest": e["digest"],
                                         "error": f"the fetch did not start: {err}"})
            raise
        ctx.actor = who
        ctx.event("catalog.fetch_started", app=e["id"], by=who)
        return {"id": e["id"], "state": "fetching", "unit": unit}

    def settings(self, q):
        import appsettings
        try:
            return appsettings.current(self.p, self.ctx(), q.get("app", ""), q.get("env", ""))
        except appsettings.SettingsError as e:
            raise self.p.PctlError(str(e)) from e

    def settings_propose(self, body, who):
        import rootcall                 # the review runs the validator the apply relies on: in root's unit too
        app, env = str(body.get("app", "")), str(body.get("env", ""))
        self.p.validate_target(app, env)
        return rootcall.run(self.p, "settings-propose", [app, env], who, payload={"changes": body.get("changes") or {}})

    # The four applies commit to the state repository, signed with the host's key: root does them, each in its own
    # unit (rootcall.py), and the broker's unit hides the key. The broker checks the person
    # and the names; root proposes again from the request and checks everything again before it commits.
    def settings_apply(self, body, who):
        import rootcall
        app, env = str(body.get("app", "")), str(body.get("env", ""))
        self.p.validate_target(app, env)
        return rootcall.run(self.p, "settings-apply", [app, env], who,
                            payload={"changes": body.get("changes") or {}, "base": str(body.get("base", ""))})

    def _clone_kw(self, body) -> dict:
        hosts = body.get("hosts")
        return {"hosts": [str(h) for h in hosts][:21] if isinstance(hosts, list) else None,
                "private": body.get("private", True) is not False, "secrets": str(body.get("secrets") or "none"),
                "data": body.get("data") is True,
                "drop": [str(k) for k in body.get("drop_secrets")][:200] if isinstance(body.get("drop_secrets"), list) else None}

    def _clone_target(self, body) -> tuple[str, str, str]:
        app, src, dst = str(body.get("app", "")), str(body.get("from", "")), str(body.get("env", ""))
        self.p.validate_target(app, src)
        if not self.p.ENV_RE.match(dst):
            raise self.p.PctlError(f"the new environment's name must match {self.p.ENV_RE.pattern} (letters and digits)")
        return app, src, dst

    def clone_propose(self, body, who):
        import rootcall                 # it reads the source's secrets to show what a copy takes: root's unit
        app, src, dst = self._clone_target(body)
        return rootcall.run(self.p, "clone-propose", [app, dst], who, payload={"from": src, **self._clone_kw(body)})

    def clone_apply(self, body, who):
        import rootcall
        app, src, dst = self._clone_target(body)
        return rootcall.run(self.p, "clone-apply", [app, dst], who,
                            payload={"from": src, "base": str(body.get("base", "")), **self._clone_kw(body)})

    def platform_settings(self, q):
        import serversettings as ss
        return ss.show(self.p, self.ctx(), self.p.CONF_PATH.read_text())

    def platform_settings_propose(self, body, who):
        import serversettings as ss
        try:
            pl = ss.plan(self.p, self.ctx(), self.p.CONF_PATH.read_text(), body.get("changes") or {})
        except ss.ConfigError as e:
            raise self.p.PctlError(str(e)) from e
        return {k: pl[k] for k in ("changes", "nothing", "notes")}

    def platform_settings_apply(self, body, who):
        """The broker may not write /etc: `pctl config set` runs as its own unit and checks everything again."""
        import serversettings as ss
        changes = body.get("changes") or {}
        try:
            ss.plan(self.p, self.ctx(), self.p.CONF_PATH.read_text(), changes)        # refuse early, with the reason
        except ss.ConfigError as e:
            raise self.p.PctlError(str(e)) from e
        pairs = [f"{k}={v}" for k, v in changes.items()]
        p = self.p.run(["systemd-run", "--wait", "--pipe", "--quiet", "--collect", "--service-type=exec",
                        "--description", f"server settings from Bridge by {who}",
                        shutil.which("pctl") or "/usr/local/sbin/pctl", "--json", "config", "set", *pairs],
                       check=False, timeout=120)
        try:
            out = json.loads(p.stdout or "null")
        except ValueError:
            out = None
        if p.returncode != 0 or not isinstance(out, dict):
            raise self.p.PctlError(((p.stderr or "").strip().splitlines() or ["the settings were not changed"])[-1][:400])
        return out

    # ------------------------------------------------------------ Compose import (composeimport.py)
    def import_propose(self, body, who, action="import-propose"):
        import rootcall
        options = {**(body.get("options") or {}), **({"env": {".env": body["env"]}} if body.get("env") else {})}
        return rootcall.run(self.p, action, [], who, payload={"text": str(body.get("text") or ""), "options": options})

    def import_apply(self, body, who):
        return self.import_propose(body, who, "import-apply")

    def import_status(self, q):
        import composeimport as ci
        try:
            return ci.status(self.ctx(), q.get("app", ""))
        except ci.ImportError_ as e:
            raise self.p.PctlError(str(e)) from e

    def ob_propose(self, body, who):
        import rootcall
        ctx = self.ctx()
        return rootcall.run(self.p, "onboard-propose", [], who,
                            payload={"analysis": self._analysis(ctx, body.get("id")), "options": body.get("options") or {}})

    def _analysis(self, ctx, aid):
        if not re.fullmatch(r"[0-9a-f]{16}", str(aid)):
            raise self.p.PctlError("unknown analysis")
        try:
            return json.loads((ctx.run / "onboarding" / f"{aid}.json").read_text())
        except OSError:
            raise self.p.PctlError("this analysis expired - analyse the repository again")

    def ob_apply(self, body, who):
        """The analysis goes with the request: root never opens a file in the broker's tree for it, and takes it as
        what it is, the sandboxed parser's reading of a repository (onboarding.propose checks what it uses)."""
        import rootcall
        ctx = self.ctx()
        return rootcall.run(self.p, "onboard-apply", [], who,
                            payload={"analysis": self._analysis(ctx, body.get("id")), "options": body.get("options") or {},
                                     "secrets": {str(k): str(v) for k, v in (body.get("secrets") or {}).items()}})

    def ob_approve(self, body, who):
        """Approve a launch held by the risk gate, then let reconcile continue right away."""
        import secrets as _s, shutil
        rid = self.approve(body, who)["approved"]
        unit = f"paas-launch-{body['app']}-{_s.token_hex(3)}"
        self.p.run(["systemd-run", f"--unit={unit}", "--collect", "--quiet", shutil.which("pctl") or "/usr/local/sbin/pctl", "reconcile"])
        return {"approved": rid, "unit": unit}

    def ob_progress(self, q):
        import onboarding as ob
        return ob.progress(self.p, self.ctx(), q["app"], q["env"], q["commit"], q["unit"], q["since"])

    def approve(self, body, who):
        import rootcall                 # root writes it down: what it deploys by is no file of the broker's
        self.p.validate_target(body["app"], body["env"])
        return rootcall.run(self.p, "approve", [body["app"], body["env"], str(body["release"])], who)

    def jobs(self, q):
        """Scheduled jobs of the live releases, with their next run and recent results (docs/jobs.md)."""
        import jobs
        rows = jobs.status(self.p, self.ctx(), q.get("app") or None)
        if q.get("app") and q.get("env") and q.get("job"):
            self.p.validate_target(q["app"], q["env"])
            try:
                return {"jobs": rows, "history": jobs.history(self.p, self.ctx(), q["app"], q["env"], q["job"], 20)}
            except jobs.JobError as e:
                raise self.p.PctlError(str(e)) from e
        return {"jobs": rows}

    def job_run(self, body, who):
        """Run a job now, on the live release, as its own unit (the result lands in its history). A job can change
        data, so the person types its name, like an environment's name for a rollback."""
        import jobs
        app, env, job = body["app"], body["env"], body["job"]
        self.p.validate_target(app, env)
        if body.get("confirm") != job:
            raise ValueError(f"type the job's name ({job}) to run it")
        _, live = jobs.live_jobs(self.p, self.ctx(), app, env)
        if job not in live:
            raise ValueError(f"{app}/{env} has no job {job!r} in its live release")
        unit = jobs.default_launcher()(self.p, app, env, job, int(self.p.now() // 60), f"manual:{who}",
                                       int(live[job]["timeout"]))
        self.ctx().event("job.started", app=app, env=env, job=job, by=who)
        return {"started": True, "unit": unit}

    def canary(self, q):
        """Running canaries: share, step, time left, and the evidence so far (docs/canary.md)."""
        import canary
        return {"canaries": canary.status(self.p, self.ctx(), q.get("app") or None)}

    def canary_act(self, body, who):
        """Promote now or retreat. Either changes what every visitor gets, so the person types the environment."""
        app, env, action = body["app"], body["env"], body["action"]
        self.p.validate_target(app, env)
        if action not in ("promote", "abort"):
            raise ValueError("action must be promote or abort")
        if body.get("confirm") != env:
            raise ValueError(f"type the environment's name ({env}) to {action} the canary")
        import rootcall                 # the switch itself runs as root, in its own unit, which says when none is running
        ok = action == "abort" and bool(body.get("schema_changed_ok"))
        return rootcall.run(self.p, f"canary-{action}", [app, env], who, schema_changed_ok=ok)

    def retry(self, body, who):
        import autodeploy as ad
        return ad.request_retry(self.p, self.ctx(), body["app"], who)

    def sessions_revoke(self, body, who):
        """End one session (id) or every other session ("others"); the session asking keeps working."""
        mine = who.split(":", 1)[1]
        tid = str(body.get("id") or "")
        if tid == "others":
            n = revoke_others(self.p.Ctx().run, mine)
        elif re.fullmatch(r"[0-9a-f]{8}", tid):
            n = revoke_tokens(self.p.Ctx().run, tid)
        else:
            raise self.p.PctlError("give a session id or \"others\"")
        with contextlib.suppress(Exception):
            self.p.Ctx().event("console.revoked", sessions=n, actor=who, which="others" if tid == "others" else tid)
        return {"ended": n, "self": tid == mine}

    def preview_link(self, body, who):
        """The link that opens a pull request's private preview in this browser (it sets the preview's pass cookie).
        A POST, so a page elsewhere cannot fetch it with the user's session; each one handed out is in the events."""
        ctx = self.ctx()
        app, env = body["app"], body["env"]
        self.p.validate_target(app, env)
        ctx.actor = who
        link = self.p.preview_link(ctx, app, env)
        ctx.event("preview.opened", app=app, env=env)
        return {"link": link}


# An SSH tunnel may use any local port (7070 is often taken or reserved on Windows), so loopback
# literals are accepted with any port. DNS rebinding always carries the attacker's own name, which
# still has to be listed in console_hosts.
LOOPBACK_HOST_RE = re.compile(r"^(?:127\.0\.0\.1|localhost|\[::1\])(?::([0-9]{1,5}))?$")


def host_allowed(host: str, allowed_hosts: set[str]) -> bool:
    host = (host or "").lower()
    if host in allowed_hosts:
        return True
    m = LOOPBACK_HOST_RE.match(host)
    return bool(m) and (m.group(1) is None or 0 < int(m.group(1)) < 65536)


_GZ: dict[str, tuple[int, bytes]] = {}


def asset_version(console_dir: Path, name: str) -> str:
    """A short name for an asset's content, so a changed file gets a new URL."""
    import zlib
    try:
        return f"{zlib.crc32((console_dir / name).read_bytes()):08x}"
    except OSError:
        return ""


def versioned(html: bytes, console_dir: Path) -> bytes:
    """index.html with every script, stylesheet and icon named by its content (/app.js?v=<crc>). A CDN in front may
    rewrite Cache-Control (Cloudflare's browser cache TTL turns no-cache into hours, and the browser then keeps an old
    app.js), but a new URL is always fetched. index.html itself is not cached, so a new release shows on reload."""
    for path, (name, _) in STATIC.items():
        v = asset_version(console_dir, name) if name != "index.html" else ""
        if v:
            html = html.replace(f'"{path}"'.encode(), f'"{path}?v={v}"'.encode())
    return branded(html)


def branded(html: bytes) -> bytes:
    """The product and console names in the page title and the application-name meta, so the sign-in screen
    (shown before any API call is allowed) can say what it is. Only names from pctl/product.py, escaped."""
    import html as _html
    try:
        import product
        pub = product.public()
    except Exception:  # noqa: BLE001 - a page without a name still works
        return html
    name = " ".join(x for x in (pub.get("name"), pub.get("console")) if x)
    if not name:
        return html
    esc = _html.escape(name, quote=True).encode()
    html = html.replace(b"<title>Console</title>", b"<title>" + esc + b"</title>")
    return html.replace(b'<meta name="application-name" content="Console">',
                        b'<meta name="application-name" content="' + esc + b'">')


def gz(name: str, raw: bytes) -> bytes:
    """Static assets compressed once per content (stdlib gzip, level 9): ~4x less to transfer."""
    import gzip, zlib
    key = zlib.crc32(raw)
    if _GZ.get(name, (None,))[0] != key:
        _GZ[name] = (key, gzip.compress(raw, 9, mtime=0))
    return _GZ[name][1]


CF_HEADERS = ("Cf-Ray", "Cf-Connecting-Ip", "Cf-Access-Jwt-Assertion", "Cf-Ipcountry")
FORWARD_HEADERS = ("Host", "Authorization", "Cf-Access-Jwt-Assertion", "Origin", "Content-Type", "Cf-Connecting-Ip",
                   "Accept", "Mcp-Protocol-Version", "Mcp-Method", "Mcp-Name")         # the last four: remote MCP
# what a broker answer may set besides the body (remote MCP and its OAuth endpoints); anything else is dropped
PASS_HEADERS = ("WWW-Authenticate", "Location", "Pragma", "Retry-After", "Allow")
PASS_TYPES = ("application/json", "text/plain; charset=utf-8")
BODY_MAX = {"/api/integrations/connect": 16384, "/api/onboarding/apply": 65536, "/api/ask": 24576,
            "/api/session/passkey/finish": 16384, "/api/session/invite/accept": 16384,
            "/api/account/passkey/finish": 16384,
            **dict.fromkeys(("/api/people/update", "/api/org/make", "/api/org/change", "/api/org/invite", "/api/org/person"), 16384),      # up to 200 apps by name
            "/api/v1/app/review": 300_000, "/api/v1/app/apply": 300_000,            # both files of an app
            "/mcp": 65536, "/oauth/token": 8192, "/oauth/register": 8192}
BODY_DEFAULT = 4096
BROKER_SOCKET = "/run/paas-console/broker.sock"
# Typed allow-list of request bodies (defence in depth in the root broker): unknown fields or wrong
# types are refused before any handler runs.
S, D, L = str, dict, list
BODY_SCHEMA = {
    "/api/rollback": {"app": S, "env": S, "confirm": S, "to": S, "schema_changed_ok": bool},
    "/api/approve": {"app": S, "env": S, "release": S},
    "/api/servers/act": {"server": S, "app": S, "env": S, "action": S, "release": S, "confirm": S, "schema_changed_ok": bool},
    "/api/preview-link": {"app": S, "env": S},
    "/api/integrations/connect": {"provider": S, "fields": D},
    "/api/integrations/check": {"provider": S},
    "/api/integrations/disconnect": {"provider": S, "confirm": S},
    "/api/integrations/verify-lock": {},
    "/api/integrations/github/start": {"origin": S, "org": S},
    "/api/integrations/github/finish": {"state": S, "code": S},
    "/api/onboarding/analyze": {"source": D},
    "/api/repo/connect": {"app": S, "url": S, "fingerprint": S},
    "/api/onboarding/propose": {"id": S, "options": D},
    "/api/onboarding/apply": {"id": S, "options": D, "secrets": D},
    "/api/onboarding/approve": {"app": S, "env": S, "release": S},
    "/api/domain": {"action": S, "domain": S, "emails": L, "confirm": S},
    "/api/backup": {"action": S},
    "/api/vault": {"action": S, "proof": S, "gen": S, "code": S},
    "/api/services/create": {"kind": S, "name": S, "memory": S},
    "/api/services/backup": {"name": S},
    "/api/services/drill": {"name": S},
    "/api/session/access": {},
    "/api/session/login": {"email": S, "password": S, "code": S},
    "/api/session/passkey/begin": {},
    "/api/session/passkey/finish": {"id": S, "credential": D},
    "/api/session/sso/begin": {"invite": S},
    "/api/session/sso/finish": {"code": S, "state": S},
    "/api/session/invite": {"token": S},
    "/api/session/invite/accept": {"token": S, "method": S, "name": S, "password": S, "code": S, "id": S,
                                   "credential": D, "key_name": S},
    "/api/people/invite": {"email": S, "role": S, "days": int, "name": S},
    "/api/people/update": {"id": S, "role": S, "active": bool, "apps": D},
    "/api/people/remove": {"id": S},
    "/api/people/reset": {"id": S, "days": int},
    "/api/people/revoke-invite": {"id": S},
    "/api/people/sso": {"issuer": S, "client_id": S, "client_secret": S, "label": S, "domains": L, "join_role": S,
                        "allow_unverified_email": bool},
    "/api/people/sso-off": {},
    "/api/org/make": {"org": S, "name": S, "customer": S, "apps": L},
    "/api/org/change": {"org": S, "name": S, "customer": S, "apps": L},
    "/api/org/remove": {"org": S},
    "/api/org/invite": {"org": S, "email": S, "name": S, "role": S, "apps": D, "days": int},
    "/api/org/person": {"org": S, "id": S, "role": S, "apps": D},
    "/api/org/leave": {"org": S, "id": S},
    "/api/org/withdraw": {"org": S, "id": S},
    "/api/account/passkey/begin": {},
    "/api/account/passkey/finish": {"id": S, "credential": D, "name": S},
    "/api/account/passkey/remove": {"id": S},
    "/api/account/password": {"current": S, "password": S},
    "/api/account/sessions/end-others": {},
    "/api/session/logout": {},
    "/api/sessions/revoke": {"id": S},
    "/api/autodeploy/retry": {"app": S},
    "/api/jobs/run": {"app": S, "env": S, "job": S, "confirm": S},
    "/api/canary": {"app": S, "env": S, "action": S, "confirm": S, "schema_changed_ok": bool},
    "/api/catalog/fetch": {"id": S},
    "/api/app/settings/propose": {"app": S, "env": S, "changes": D},
    "/api/app/settings/apply": {"app": S, "env": S, "changes": D, "base": S},
    "/api/env/clone/propose": {"app": S, "from": S, "env": S, "hosts": L, "private": bool, "secrets": S, "data": bool},
    "/api/env/clone/apply": {"app": S, "from": S, "env": S, "hosts": L, "private": bool, "secrets": S, "data": bool, "base": S},
    "/api/platform/settings/propose": {"changes": D},
    "/api/platform/settings/apply": {"changes": D},
    "/api/import/propose": {"text": S, "env": S, "options": D},
    "/api/import/apply": {"text": S, "env": S, "options": D},
    "/api/ask": {"q": S, "history": L},
    "/api/ask/engine": {"engine": S},
    "/api/actions/confirm": {"id": S},
    "/api/actions/dismiss": {"id": S},
    "/api/mcp/decide": {"id": S, "allow": bool, "role": S},
    "/api/mcp/revoke": {"id": S},
    "/api/mcp/key": {"name": S, "role": S, "days": int},
    "/api/mcp/remote": {"enabled": bool, "host": S, "role": S, "bridge": S},
    "/api/laptop/decide": {"code": S, "allow": bool, "role": S, "days": int},
    "/api/laptop/end": {"id": S},
}
LONG_FIELDS = {(_path, _field): 64 * 1024 for _path in ("/api/import/propose", "/api/import/apply") for _field in ("text", "env")}   # a Compose file and its .env
# and the body that carries them: JSON writes a newline or a quote in two bytes, so twice one of them and room for the
# options (up to 0.22.0 these routes took the 4 KB default, and a Compose file over about 4 KB got 413)
for _path, _field in LONG_FIELDS:
    BODY_MAX[_path] = max(BODY_MAX.get(_path, BODY_DEFAULT), 2 * LONG_FIELDS[(_path, _field)] + 16384)


def teamapi_paths() -> tuple[str, ...]:
    import teamapi
    return teamapi.SESSION_PATHS


def with_words(events: list[dict]) -> list[dict]:
    """An event somebody is sent a message about carries that message's title: Bridge's Activity says the same, where it has no
    better words of its own (up to 0.26 it said "deploy release step interrupted")."""
    import notify
    told = {k: v[0] for k, v in notify.EVENTS.items()}
    return [{**e, "said": told[e["event"]]} if isinstance(e.get("event"), str) and e["event"] in told else e for e in events]


def count(q: dict, name: str, usual: int, most: int) -> int:
    """How many lines or minutes a page asks for, between 1 and `most`; KeyError, which is the client's mistake, for no number."""
    said = q.get(name, str(usual))
    if not re.fullmatch(r"-?[0-9]{1,12}", said):
        raise KeyError(name)
    return max(1, min(int(said), most))


def check_body(path: str, body) -> str | None:
    """None when the body matches the route's schema, else the reason."""
    schema = BODY_SCHEMA.get(path)
    if schema is None:
        return "no schema for this route"
    if not isinstance(body, dict):
        return "JSON object expected"
    for k, v in body.items():
        if k not in schema:
            return f"unexpected field {k!r}"
        if v is not None and not isinstance(v, schema[k]):
            return f"field {k!r} must be {schema[k].__name__}"
        if isinstance(v, str) and len(v) > LONG_FIELDS.get((path, k), 4096):
            return f"field {k!r} too long"
    return None
REQ_MAX = 128 * 1024


class Broker:
    """Every decision about a request: Host allow-list, Cloudflare Access verification, token auth,
    role, CSRF/JSON checks, dispatch, redaction. Runs as root - in the broker process behind the
    unprivileged front (review BR-07) or in-process for `pctl serve --port N` (tests, development).
    A request is a plain dict, so the front can be a different, unprivileged process."""

    NEEDS = {"/api/rollback": "deploy", "/api/approve": "deploy", "/api/onboarding/approve": "deploy",
             "/api/preview-link": "deploy", "/api/autodeploy/retry": "deploy", "/api/jobs/run": "deploy", "/api/canary": "deploy", "/api/ask": "read",
             "/api/servers/act": "deploy",
             "/api/actions/confirm": "deploy", "/api/actions/dismiss": "deploy",
             "/api/mcp/decide": "read", "/api/mcp/revoke": "deploy",   # decide: approving needs deploy (mcpremote)
             "/api/laptop/decide": "read", "/api/laptop/end": "read",  # as far as one's own rights go; one's own laptops (laptop.py)
             "/api/org/invite": "deploy", "/api/org/person": "deploy", "/api/org/leave": "deploy", "/api/org/withdraw": "deploy",      # of one's own organization (orgapi.py)
             "/api/account/passkey/begin": "read", "/api/account/passkey/finish": "read",
             "/api/account/passkey/remove": "read", "/api/account/password": "read",
             "/api/account/sessions/end-others": "read"}                                              # else admin
    GET_NEEDS = {"/api/sessions": "admin", "/api/people": "admin"}                                  # else read

    def __init__(self, pctl, intel, allowed_hosts: set[str], wg_state=None, web_state=None):
        import access
        import weblogin
        import wgaccess
        self.pctl, self.access, self.wgaccess, self.weblogin = pctl, access, wgaccess, weblogin
        self._wg_state = wg_state or self._wg_read
        self._web_state = web_state or (lambda: weblogin.load())
        api = self.api = Api(pctl, intel)
        conf = dict(pctl.Ctx().p)
        edge_console = pctl.edge_state(pctl.Ctx()).get("console") or {}
        conf.update({k: edge_console[k] for k in ("console_hosts", "access_team", "access_aud") if k in edge_console})
        if not conf.get("access_admin") and edge_console.get("access_admin"):
            conf["access_admin"] = edge_console["access_admin"]         # first apply; later changes only from the CLI
        self.conf = conf
        wg = self._wg_state()
        self.wg_hosts = {wg["bridge_host"]} if wg.get("bridge_host") else set()
        web = weblogin.host(self._web_state())
        self.web_hosts = {web} if web else set()       # password + code sign-in (docs/access.md, "Web sign-in")
        self.allowed_hosts = (set(allowed_hosts) | {h.lower() for h in conf.get("console_hosts", [])} | self.wg_hosts
                              | self.web_hosts)
        import laptop
        import mcpremote
        import orgapi
        import teamapi
        self.mcpremote, self.mcp = mcpremote, mcpremote.Remote(pctl)
        self.laptops = laptop.Laptops(pctl, lambda who: laptop.may(who, web=self._web_state(), wg=self._wg_state(), conf=self.conf))
        self._hosts = (set(self.allowed_hosts), {h.lower() for h in conf.get("console_hosts", [])} | self.web_hosts)
        self._mcp_load()
        self.run_dir = pctl.Ctx().run
        self.last = time.time()
        self.GET = {"/api/overview": api.overview, "/api/app": api.app, "/api/diff": api.diff, "/api/logs": api.logs,
                    "/api/events": api.events, "/api/doctor": api.doctor, "/api/signals": api.signals, "/api/metrics": api.metrics, "/api/traffic": api.traffic, "/api/jobs": api.jobs, "/api/canary": api.canary,
                    "/api/integrations": api.integrations, "/api/servers": api.servers,
                    "/api/readiness": lambda q: pctl.readiness(pctl.Ctx()),
                    "/api/guide": api.guide,
                    "/api/recovery": lambda q: pctl.recovery_overview(pctl.Ctx()),
                    "/api/situation": lambda q: __import__("situation").cached(pctl, pctl.Ctx()),
                    "/api/domain": lambda q: pctl.domain_action(pctl.Ctx(), "status", None, [], ""),
                    "/api/onboarding/progress": api.ob_progress, "/api/deployments": api.deployments, "/api/build-log": api.build_log, "/api/services": api.services, "/api/machine": api.machine,
                    "/api/catalog": api.catalog, "/api/app/settings": api.settings,
                    "/api/platform/settings": api.platform_settings, "/api/import/status": api.import_status,
                    "/api/ask": api.ask_poll, "/api/ask/status": api.ask_status, "/api/actions": api.actions,
                    "/api/session": None, "/api/sessions": None, "/api/mcp": None, "/api/mcp/request": None,
                    "/api/people": None, "/api/account": None, "/api/orgs": None, "/api/usage": None, "/api/laptops": None, "/api/laptop/request": None}
        self.POST = {"/api/rollback": api.rollback, "/api/approve": api.approve, "/api/preview-link": api.preview_link,
                     "/api/servers/act": api.servers_act,
                     "/api/integrations/connect": api.ig_connect, "/api/integrations/check": api.ig_check,
                     "/api/integrations/disconnect": api.ig_disconnect, "/api/integrations/verify-lock": api.ig_verify_lock,
                     "/api/integrations/github/start": api.ig_github_start, "/api/integrations/github/finish": api.ig_github_finish,
                     "/api/onboarding/analyze": api.ob_analyze, "/api/onboarding/propose": api.ob_propose,
                     "/api/repo/connect": api.repo_connect,
                     "/api/onboarding/apply": api.ob_apply, "/api/onboarding/approve": api.ob_approve,
                     "/api/domain": api.domain, "/api/backup": api.backup, "/api/vault": api.vault,
                     "/api/services/create": api.svc_create, "/api/services/backup": api.svc_backup,
                     "/api/services/drill": api.svc_drill, "/api/autodeploy/retry": api.retry, "/api/jobs/run": api.job_run, "/api/canary": api.canary_act,
                     "/api/sessions/revoke": api.sessions_revoke, "/api/catalog/fetch": api.catalog_fetch,
                     "/api/app/settings/propose": api.settings_propose, "/api/app/settings/apply": api.settings_apply,
                     "/api/env/clone/propose": api.clone_propose, "/api/env/clone/apply": api.clone_apply,
                     "/api/platform/settings/propose": api.platform_settings_propose,
                     "/api/platform/settings/apply": api.platform_settings_apply,
                     "/api/import/propose": api.import_propose, "/api/import/apply": api.import_apply,
                     "/api/ask": api.ask_start, "/api/ask/engine": api.ask_engine,
                     "/api/actions/confirm": api.action_confirm, "/api/actions/dismiss": api.action_dismiss,
                     "/api/mcp/decide": None, "/api/mcp/revoke": None, "/api/mcp/key": None,
                     "/api/mcp/remote": None, "/api/laptop/decide": None, "/api/laptop/end": None,
                     **{p: None for p in teamapi.PEOPLE_POST + teamapi.ACCOUNT_POST + orgapi.POST}}
        self.team = teamapi.Team(self)

    def _mcp_load(self) -> None:
        """Remote MCP: its own name, nothing else answers there (docs/mcp.md). Re-read after Bridge turns it on or
        off; the front picks the new names up within a minute (its config cache)."""
        self.mcp_conf = self.mcpremote.conf(self.pctl.Ctx())
        mh = self.mcpremote.host(self.mcp_conf)
        self.mcp_hosts = {mh} if mh else set()
        self.allowed_hosts = self._hosts[0] | self.mcp_hosts
        self.public_hosts = self._hosts[1] | self.mcp_hosts

    def _wg_read(self) -> dict:
        """The access state, or nothing when the broker cannot read it: private access is then off, and Bridge
        stays up on its other listeners (up to 0.23 an unreadable file stopped the broker from starting; the
        doctor's broker-access check names the file)."""
        try:
            return self.wgaccess.load()
        except (OSError, ValueError) as e:
            self.pctl.log("warn", "console: the WireGuard access state is not readable", error=str(e)[:160])
            return {}

    def wg_ip(self) -> str | None:
        """The address of the WireGuard listener (pctl access), re-read so that a change applies at once."""
        with contextlib.suppress(Exception):
            return self._wg_state().get("host_ip") or None
        return None

    def front_config(self) -> dict:
        """What the unprivileged front needs to know (nothing secret)."""
        return {"allowed_hosts": sorted(self.allowed_hosts), "mcp_hosts": sorted(self.mcp_hosts)}

    def js(self, code: int, obj) -> tuple[int, bytes]:
        return code, self.pctl.redact(json.dumps(obj, default=str)).encode()

    def _auth(self, headers: dict, claims) -> dict | None:
        h = headers.get("Authorization", "")
        meta = check_token(self.run_dir, h[7:]) if h.startswith("Bearer ") else None
        if meta and claims and claims.get("web"):
            # web sign-in host: only tokens from a web sign-in, for an account that is still active, never above its
            # CURRENT role or the host's (docs/team.md); a session from before accounts belongs to the owner
            cur = None
            if meta.get("web"):
                import users
                with contextlib.suppress(Exception):
                    cur = users.role_now(users.load(legacy=self._web_state()), meta.get("user") or users.OWNER,
                                         claims["role"])
            if not cur:
                meta = None
            else:
                if RANK[cur] < RANK[meta["role"]]:
                    meta = {**meta, "role": cur}
                elif RANK[cur] > RANK[meta["role"]]:
                    meta = {**meta, "account": cur}        # raised since this sign-in: the next one has it
                try:                                       # an account limited to some apps (appscope.py)
                    lim = users.apps_now(users.load(legacy=self._web_state()), meta.get("user") or users.OWNER)
                except Exception:                          # fail closed: no answer about the limit, no session
                    lim, meta = None, None
                if meta is not None and lim:
                    meta = {**meta, "apps": lim}
        elif meta and not claims:
            # loopback (SSH): only the CLI's own tokens; a token bound to a device, an Access identity or a web
            # sign-in stays on its own listener
            if meta.get("device") or meta.get("email") or meta.get("web"):
                meta = None
        elif meta and claims and claims.get("device"):
            # through WireGuard: only tokens minted for THIS device, never above its CURRENT role (removing the
            # device or lowering its role takes effect at the next request)
            if meta.get("device") != claims["device"]:
                meta = None
            elif RANK[claims["role"]] < RANK[meta["role"]]:
                meta = {**meta, "role": claims["role"]}
        elif meta and claims:
            # through Cloudflare: only email-bound tokens of the same identity, and never more than the
            # identity's CURRENT role on the origin allow-list (review BR-02); CLI tokens are loopback-only
            cur = self.access.role_for(claims["email"], self.conf)
            if meta.get("email") != claims["email"] or not cur:
                meta = None
            elif RANK[cur] < RANK[meta["role"]]:
                meta = {**meta, "role": cur}
        return meta

    def handle(self, req: dict) -> tuple[int, bytes]:
        """req: {method, path, query, headers (FORWARD_HEADERS), cf (any Cloudflare header present), body}."""
        try:
            return self._handle(req)
        except Exception as e:       # it may be nobody we know: the journal gets the file and the place, they get neither
            import unexpected
            unexpected.answer(self.pctl, "console request failed", e, path=str(req.get("path") or "")[:200])
            return self.js(500, {"error": "internal error (see journal)"})

    def _handle(self, req: dict) -> tuple[int, bytes]:
        self.last = time.time()
        if isinstance(req.get("body"), bytes):       # from a front in this process: over the socket _recv_frame has read it
            req = {**req, "body": req["body"].decode()}
        headers = {k: str(v) for k, v in (req.get("headers") or {}).items() if k in FORWARD_HEADERS}
        method, path = req.get("method"), str(req.get("path") or "")
        host = headers.get("Host", "").lower()
        via = req.get("via") or "loopback"          # which listener accepted it (the front knows, headers don't)
        if not host_allowed(host, self.allowed_hosts):  # DNS rebinding defence
            return self.js(421, {"error": "unexpected Host header"})
        if via == "tunnel" and host not in self.public_hosts:
            return self.js(421, {"error": "unexpected Host header on the tunnel listener"})
        if host in self.mcp_hosts:
            if via == "wg":
                return self.js(421, {"error": "unexpected Host header on the WireGuard listener"})
            # remote MCP and its OAuth endpoints, and nothing else: no Access, no console session on this name
            return self.mcp.handle({**req, "method": method, "path": path}, headers, self.mcp_conf)
        refused, claims = self._claims(req, headers, host, via)
        if refused:
            return refused
        if path.startswith("/api/v1/"):
            return self._v1(method, path, req, headers, claims, host, via)
        if method == "GET":
            return self._get(path, dict(req.get("query") or {}), headers, claims, host, via)
        if method == "POST":
            return self._post(path, str(req.get("body") or ""), headers, claims, host, via)
        return self.js(405, {"error": "method not allowed"})

    def _v1(self, method: str, path: str, req: dict, headers: dict, claims, host: str, via: str) -> tuple[int, bytes]:
        """The versioned API for programs (apiv1.py): with a key of `pctl api-key` or of `pctl login`, or with a session of Bridge."""
        import apikeys
        import apiv1
        import laptop
        pctl, said = self.pctl, headers.get("Authorization", "").removeprefix("Bearer ")
        origin, raw = headers.get("Origin"), str(req.get("body") or "")
        if method == "POST" and origin and urlsplit(origin).netloc.lower() != host:
            return self.js(403, {"error": "cross-origin request refused"})
        if method == "POST" and headers.get("Content-Type", "").split(";")[0] != "application/json":
            return self.js(415, {"error": "JSON required"})
        if len(raw.encode()) > BODY_MAX.get(path, BODY_DEFAULT):
            return self.js(413, {"error": "body too large"})
        if path in apiv1.OPEN:
            meta = {"id": "nobody", "address": laptop.place(headers, via), "bridge": f"{'http' if via == 'loopback' else 'https'}://{host}"}
        elif said.startswith(laptop.PREFIX):
            meta = None if claims and claims.get("email") else self.laptops.session(said, (claims or {}).get("role"))
        elif said.startswith(apikeys.PREFIX):                     # a person whom Cloudflare Access has proven is no program with a key
            meta = None if claims and claims.get("email") else apikeys.session(pctl.Ctx(), said, (claims or {}).get("role"))
            if meta:
                meta["key"] = said                                # for root, which looks at it itself before it changes an app's files
        else:
            meta = self._auth(headers, claims)
        if not meta:
            return self.js(401, {"error": "no valid key", "hint": f"sudo {pctl.PRODUCT['cli']} api-key add NAME --role deploy"})
        try:
            code, out = apiv1.answer(pctl, self.api, method, path, dict(req.get("query") or {}), raw, {**meta, "laptops": self.laptops}, f"console:{meta['id']}")
            return (code, json.dumps(out).encode()) if path in apiv1.OPEN else self.js(code, out)          # those give a key, which is taken out of everything else
        except laptop.Refused as e:
            return self.js(400, {"error": e.code or str(e), "hint": str(e)})
        except BlockingIOError:
            return self.js(409, {"error": "another operation is in progress", "hint": "try again in a moment"})
        except Exception as e:
            if isinstance(e, (ValueError, KeyError)) or isinstance(e, pctl.PctlError) and path not in apiv1.OPEN:
                return self.js(409 if getattr(e, "check", None) else 400, {"error": str(e), "hint": getattr(e, "hint", None)})
            import unexpected
            said = unexpected.answer(pctl, "API request failed", e, path=path)               # in the journal, with where it was; a stranger is told less
            return self.js(500, said if path not in apiv1.OPEN else {"error": "the server cannot let a laptop in now", "hint": "whoever looks after it finds why in the journal of paas-console-broker"})

    def _claims(self, req: dict, headers: dict, host: str, via: str) -> tuple:
        """(the refusal, None) or (None, who the listener and the headers prove it is; None on loopback over SSH)."""
        pctl, claims = self.pctl, None
        if via == "wg":
            # the listener is bound to the WireGuard interface and WireGuard only accepts a source address from
            # the key it belongs to, so the peer address identifies the device (docs/access.md)
            if host not in self.wg_hosts:
                return self.js(421, {"error": "unexpected Host header on the WireGuard listener"}), None
            dev = self.wgaccess.device_for(self._wg_state(), req.get("peer"))
            if not dev:
                pctl.log("warn", "console: WireGuard peer is not a registered device", peer=str(req.get("peer"))[:45])
                return self.js(403, {"error": "this device is not registered (pctl access add)"}), None
            claims = {"device": dev["name"], "role": dev["role"]}
        elif host in self.web_hosts:
            # web sign-in: reached through the tunnel (or loopback for local checks); the state is re-read on
            # every request, so `pctl access web off` and a role change apply at once
            st = self._web_state()
            if self.weblogin.host(st) != host:
                return self.js(403, {"error": "web sign-in is off on this console"}), None
            claims = {"web": True, "role": st.get("role", "admin")}
        # the tunnel listener ALWAYS needs a Cloudflare Access identity that WE verify; on loopback, anything
        # that looks like Cloudflare (public hostname or its headers) needs it too; plain loopback over SSH
        # stays the recovery path
        elif via == "tunnel" or host in self.public_hosts or req.get("cf"):
            try:
                claims = self.access.verify(headers.get("Cf-Access-Jwt-Assertion", ""),
                                            self.conf.get("access_team", ""), self.conf.get("access_aud", ""))
            except self.access.AccessError as e:
                pctl.log("warn", "console: Access verification failed", reason=str(e))
                return self.js(403, {"error": f"Cloudflare Access required: {e}"}), None
        return None, claims

    def _get(self, path: str, query: dict, headers: dict, claims, host: str, via: str = "loopback") -> tuple[int, bytes]:
        pctl = self.pctl
        if path not in self.GET:
            return self.js(404, {"error": "not found"})
        meta = self._auth(headers, claims)
        if not meta:
            return self.js(401, {"error": "missing or expired console token - run: pctl console"})
        need = self.GET_NEEDS.get(path)
        if need and RANK.get(meta["role"], 0) < RANK[need]:
            return self.js(403, {"error": f"this needs an {need} session"})
        import appscope
        why = appscope.check_get(meta, path, query)
        if why:
            return self.js(403, {"error": why})
        if path == "/api/session":
            return self.js(200, {"role": meta["role"], "id": meta.get("id"), "expires": int(meta.get("exp", 0)),
                                 "via": session_via(meta), **({"web": True} if meta.get("web") else {})})
        if path == "/api/sessions":
            return self.js(200, self._sessions(meta))
        import laptop
        import users
        try:
            if path == "/api/people":
                return self.js(200, self.team.people(meta, host))
            if path == "/api/account":
                return self.js(200, self.team.account(meta))
            if path in ("/api/orgs", "/api/usage"):
                import orgapi
                return self.js(200, orgapi.listed(self.team, meta) if path == "/api/orgs" else orgapi.usage(self.team, meta, query))
            if path == "/api/mcp":
                return self.js(200, self.mcp.status())
            if path == "/api/laptops":
                return self.js(200, {"laptops": [r for r in self.laptops.listed(laptop.person(meta, self._wg_state())) if r["mine"] or meta["role"] == "admin"]})
            if path == "/api/laptop/request":
                return self.js(200, self.laptops.asked(query.get("code", ""), meta, laptop.place(headers, via)))
            if path == "/api/mcp/request":
                return self.js(200, self.mcp.bridge_request(query.get("id", ""), meta))
            if meta.get("apps") and path in appscope.FILTERS:
                return self.js(200, appscope.FILTERS[path](meta, self.GET[path](query)))
            return self.js(200, self.GET[path](query))
        except (users.UserError, self.mcpremote.McpError, laptop.Refused) as e:
            return self.js(400, {"error": str(e)})
        except KeyError as e:
            return self.js(400, {"error": f"missing or unusable parameter {e}"})
        except pctl.PctlError as e:
            return self.js(400, {"error": str(e), "hint": getattr(e, "hint", None)})
        except Exception as e:  # never leak a traceback to the client
            import unexpected
            return self.js(500, unexpected.answer(pctl, "console request failed", e, path=path))

    def _post(self, path: str, raw: str, headers: dict, claims, host: str, via: str) -> tuple[int, bytes]:
        pctl = self.pctl
        origin = headers.get("Origin")
        if origin and urlsplit(origin).netloc.lower() != host:
            return self.js(403, {"error": "cross-origin request refused"})
        if headers.get("Content-Type", "").split(";")[0] != "application/json":
            return self.js(415, {"error": "JSON required"})
        if len(raw.encode()) > BODY_MAX.get(path, BODY_DEFAULT):
            return self.js(413, {"error": "body too large"})
        try:
            parsed = json.loads(raw or "{}")
            json.dumps(parsed, ensure_ascii=False).encode()        # half a character ("\ud800") can be neither stored nor sent
        except (ValueError, RecursionError):        # nested as deep as its length allows
            return self.js(400, {"error": "bad request: invalid JSON"})
        import stepup
        again = parsed.pop("again", None) if path in stepup.PATHS and isinstance(parsed, dict) else None
        why = check_body(path, parsed) if path in self.POST or path.startswith("/api/session/") else None
        if why:
            return self.js(400, {"error": f"bad request: {why}"})
        if path == "/api/session/access" and claims and claims.get("web"):
            methods = {}
            with contextlib.suppress(Exception):
                methods = self.team.methods()
            return self.js(401, {"error": "sign in first", "login": True, "methods": methods})
        if path in teamapi_paths():
            return self.team.session_post(path, parsed, headers, claims, via, host)
        if path == "/api/session/logout":
            meta = self._auth(headers, claims)
            if not meta:
                return self.js(401, {"error": "no session"})
            revoke_tokens(self.run_dir, meta["id"])
            return self.js(200, {"ok": True})
        if path == "/api/session/access":
            return self._access_session(claims)
        if path not in self.POST:
            return self.js(404, {"error": "not found"})
        meta = self._auth(headers, claims)
        if not meta:
            return self.js(401, {"error": "missing or expired console token - run: pctl console"})
        need = self.NEEDS.get(path, "admin")
        if RANK.get(meta["role"], 0) < RANK[need]:
            if RANK.get(meta.get("account"), 0) >= RANK[need]:
                return self.js(403, {"error": f"your role was raised to {meta['account']} after you signed in: sign out and in again to use it"})
            return self.js(403, {"error": "this console session is read-only" if meta["role"] == "read"
                                 else f"this needs an {need} session: sudo pctl console --role {need}"})
        import appscope
        why = appscope.check_post(meta, path, parsed if isinstance(parsed, dict) else {})
        if why:
            return self.js(403, {"error": why})
        import users
        try:
            stepup.prove(self.team, path, parsed, again, meta, host, self.team._client(headers, via))
        except users.UserError as e:
            return self.js(400, {"error": str(e), **getattr(e, "answer", {})})
        if path.startswith("/api/mcp/"):
            return self._mcp_post(path, parsed, meta, host)
        if path.startswith("/api/laptop/"):
            return self._laptop_post(path, parsed, meta)
        if path.startswith(("/api/people/", "/api/account/", "/api/org/")):
            return self._team_post(path, parsed, meta, host, claims)
        try:
            return self.js(200, self.POST[path](parsed, f"console:{meta['id']}"))
        except BlockingIOError:
            return self.js(409, {"error": "another operation is in progress - retry in a moment"})
        except (KeyError, ValueError) as e:
            return self.js(400, {"error": f"bad request: {e}"})
        except pctl.PctlError as e:
            return self.js(409 if getattr(e, "check", None) else 400,
                           {"error": str(e), "hint": getattr(e, "hint", None),
                            **({"schema": e.check} if getattr(e, "check", None) else {})})
        except Exception as e:
            import unexpected
            return self.js(500, unexpected.answer(pctl, "console mutation failed", e, path=path))

    def _access_session(self, claims) -> tuple[int, bytes]:
        """The session of somebody whom WireGuard or Cloudflare Access has already proven."""
        pctl = self.pctl
        if claims and claims.get("device"):   # registered device -> session
            role = claims["role"]
            ttl = 3600 if role == "admin" else TOKEN_TTL
            tok = mint_token(self.run_dir, role, ttl, device=claims["device"])
            with contextlib.suppress(Exception):
                pctl.Ctx().event("console.session", role=role, via="wireguard", device=claims["device"])
            return self.js(200, {"token": tok, "role": role, "expires_in": ttl})
        # Access-verified identity -> short-lived console session
        if not claims:
            return self.js(403, {"error": "only available through Cloudflare Access or a registered WireGuard device"})
        role = self.access.role_for(claims["email"], self.conf)
        if role == "admin" and not self.conf.get("access_admin_web"):
            role = "deploy"     # admin over the web only if the owner opted in (review BR-01)
        if not role:
            pctl.log("warn", "console: Access identity not on the allow-list", email=claims["email"])
            return self.js(403, {"error": "this identity is not allowed on this console (platform.toml access_*)"})
        cap = 3600 if role == "admin" else TOKEN_TTL
        ttl = int(max(300, min(cap, float(claims.get("exp", 0)) - time.time())))
        tok = mint_token(self.run_dir, role, ttl, claims["email"])
        with contextlib.suppress(Exception):
            pctl.Ctx().event("console.session", role=role, via="access", email=claims["email"])
        return self.js(200, {"token": tok, "role": role, "expires_in": ttl})

    def _team_post(self, path: str, body: dict, meta: dict, host: str, claims) -> tuple[int, bytes]:
        """People (admin) and one's own account (docs/team.md)."""
        import oidc
        import users
        import webauthn
        who = f"user:{meta['user']}" if meta.get("user") else f"console:{meta['id']}"
        try:
            if path.startswith("/api/people/"):
                return self.js(200, self.team.people_post(path, body, meta, who))
            if path.startswith("/api/org/"):
                import orgapi
                return self.js(200, orgapi.post(self.team, path, body, meta, who))
            if not (claims and claims.get("web")):
                return self.js(400, {"error": "passkeys and passwords belong to the web sign-in address"})
            return self.js(200, self.team.account_post(path, body, meta, host, who))
        except (users.UserError, oidc.OidcError, webauthn.WebAuthnError) as e:
            return self.js(400, {"error": str(e)})

    def _mcp_post(self, path: str, body: dict, meta: dict, host: str = "") -> tuple[int, bytes]:
        """Bridge's side of remote MCP: approve or decline a sign-in, disconnect a client, make a connection key,
        turn it on or off (admin)."""
        who = f"console:{meta['id']}"
        try:
            if path == "/api/mcp/remote":
                return self.js(200, self._mcp_remote(body, host, who))
            if path == "/api/mcp/decide":
                return self.js(200, self.mcp.bridge_decide(body.get("id", ""), bool(body.get("allow")), body.get("role"),
                                                           meta, who))
            if path == "/api/mcp/revoke":
                return self.js(200, self.mcp.revoke_grant(body.get("id", ""), who))
            return self.js(200, self.mcp.new_key(body.get("name", ""), body.get("role") or "read",
                                                 int(body.get("days") or 90), who))
        except self.mcpremote.McpError as e:
            return self.js(400, {"error": str(e)})

    def _laptop_post(self, path: str, body: dict, meta: dict) -> tuple[int, bytes]:
        """A person lets a laptop in, or ends one (docs/laptop.md)."""
        import laptop
        import users
        who = laptop.person(meta, self._wg_state())
        u = users.load(legacy=self._web_state())["users"].get(who["user"]) or {} if "user" in who else {}
        by = u.get("email") or u.get("name") or who.get("user") or who.get("email") or who.get("device") or f"a session of `{self.pctl.PRODUCT['cli']} console`"
        try:
            if path == "/api/laptop/decide":
                return self.js(200, self.laptops.decide(body.get("code") or "", bool(body.get("allow")), body.get("role"), int(body.get("days") or 30), who, by))
            n = self.laptops.end(str(body.get("id") or ""), by, None if meta["role"] == "admin" else who)
            return self.js(200, {"ended": n})
        except laptop.Refused as e:
            return self.js(400, {"error": str(e)})

    def _mcp_remote(self, body: dict, host: str, who: str) -> dict:
        """On (host, role; people sign in on the Bridge address this request came to) or off, with the tunnel route
        when the platform can set it (mcptools.through_tunnel)."""
        import mcptools
        pctl, mr = self.pctl, self.mcpremote
        bridge = (body.get("bridge") or "").rstrip("/")
        if body.get("enabled"):
            u = urlsplit(bridge)
            if not u.hostname or (u.hostname.lower() not in self._hosts[0] and u.hostname not in ("127.0.0.1", "localhost")):
                raise mr.McpError("the Bridge address must be one this console answers on")
            if u.hostname.lower() != (host or "").split(":")[0].lower() and u.hostname not in ("127.0.0.1", "localhost"):
                raise mr.McpError("turn it on from the Bridge address people will sign in on")
        ctx = pctl.Ctx()
        before = mr.conf(ctx).get("host") if mr.host(mr.conf(ctx)) else None
        c = mr.configure(pctl, ctx, enabled=bool(body.get("enabled")), host_name=body.get("host"), bridge=bridge or None,
                         role=body.get("role") or None, who=who)
        route = mcptools.reroute(pctl, ctx, before, c)
        self._mcp_load()
        return {**self.mcp.status(), "route": route, "manual": None if not c.get("enabled") or (route and route.get("ok")) else
                f"route {c['host']} to {mcptools.CONSOLE_PUBLIC_SOCK} in your tunnel (no Access application on that name)"}

    def _sessions(self, meta: dict) -> dict:
        """Who holds a console session now, how sign-in is protected, and the recent sign-ins and failures."""
        pctl, wl = self.pctl, self.weblogin
        names = {}
        with contextlib.suppress(Exception):
            import users
            names = {u["id"]: u.get("email") or u.get("name") or u["id"]
                     for u in users.load(legacy=self._web_state())["users"].values()}
        rows = [{**t, "current": t["id"] == meta.get("id"), **({"person": names.get(t["user"], t["user"])} if t.get("user") else {})}
                for t in list_tokens(self.run_dir)]
        rows.sort(key=lambda t: (not t["current"], -(t.get("created") or 0)))
        web = {"on": False}
        with contextlib.suppress(Exception):
            st = self._web_state()
            if wl.ready(st):
                web = {"on": True, "host": wl.host(st), "role": st.get("role", "admin"),
                       "session_minutes": wl.TTL.get(st.get("role", "admin"), 3600) // 60, **wl.limits(self.run_dir)}
        kinds = ("console.session", "console.signin_failed", "console.confirm", "console.revoked", "access.", "user.")
        events = [e for e in pctl.read_events(pctl.Ctx(), 3000) if str(e.get("event", "")).startswith(kinds)][-40:][::-1]
        return {"sessions": rows, "web": web, "events": events}

    def warm_forever(self):  # keep diagnostics fresh while a console session is open (CPU only while in use)
        pctl = self.pctl
        time.sleep(4)  # let the first page view (which started this socket-activated process) go first
        while True:
            try:
                c = pctl.Ctx()
                pctl.drift_cached(c, 0) if c.repo.exists() else None   # reads only, when the broker cannot drop privileges
                pctl.signals_store(c, 120)  # cursor-based: folds only new proxy log lines
            except Exception as e:
                pctl.log("warn", "console warm-up failed", error=type(e).__name__)
            time.sleep(120)


def _send_frame(sock, obj) -> None:
    """Its length, and the JSON. A request's body goes behind that as the bytes it came in (`raw`: how many): a text inside a text grows with every
    quote and every letter that is not Latin, so a Compose file within its limit was too large here. All of it in one piece: a second one, even
    with nothing in it, finds the connection closed when the answer was quicker."""
    raw = obj.get("body")
    if isinstance(raw, bytes):
        obj = {**{k: v for k, v in obj.items() if k != "body"}, "raw": len(raw)}
    data = json.dumps(obj).encode()
    sock.sendall(len(data).to_bytes(4, "big") + data + (raw if isinstance(raw, bytes) else b""))


def _recv_bytes(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(65536, n - len(buf)))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return bytes(buf)


def _recv_frame(sock, limit: int) -> dict:
    n = int.from_bytes(_recv_bytes(sock, 4), "big")
    if n > limit:
        raise ValueError("frame too large")
    obj = json.loads(_recv_bytes(sock, n))
    if isinstance(obj, dict) and "raw" in obj:
        raw = obj.pop("raw")
        if not isinstance(raw, int) or not 0 <= raw <= max(BODY_MAX.values()):
            raise ValueError("body too large")
        obj["body"] = _recv_bytes(sock, raw).decode()
    return obj


PUBLIC_SOCKET = "/run/paas-console-public/http.sock"     # paas-console-public.socket (the tunnel's listener)
LOOPBACK_ADDRS = ("127.0.0.1", "::1", "::ffff:127.0.0.1")


def _send_origin(sock, conn) -> None:
    """Before the request: the visitor's connection itself (SCM_RIGHTS), so that the broker learns from the kernel
    which listener accepted it and, on WireGuard, which address it came from. The front only relays it."""
    if conn is not None:
        socket.send_fds(sock, [b"F"], [conn.fileno()])
    else:
        sock.sendall(b"-")


def _recv_origin(sock) -> int | None:
    """The connection the front passed (a file descriptor the caller closes), or None."""
    msg, fds, _flags, _addr = socket.recv_fds(sock, 1, 4)
    if msg not in (b"F", b"-") or (msg == b"F") != (len(fds) == 1):
        for fd in fds:
            os.close(fd)
        raise ValueError("bad origin marker")
    return fds[0] if fds else None


def origin_of(fd: int, wg_ip: str | None) -> tuple[str, str | None] | None:
    """(via, peer) of a visitor's connection, read from the kernel: the tunnel's unix socket, a loopback listener,
    or the WireGuard listener (bound to the interface, so the peer address is the device's tunnel address).
    None for anything else. A front that is not trustworthy cannot choose these values (it cannot open INET
    sockets: RestrictAddressFamilies=AF_UNIX), so a request it claims came from a device or from SSH is checked."""
    s = socket.socket(fileno=os.dup(fd))
    try:
        if s.family == socket.AF_UNIX:
            name = s.getsockname()
            name = name.decode(errors="replace") if isinstance(name, bytes) else name
            return ("tunnel", None) if name == PUBLIC_SOCKET else None
        if s.family not in (socket.AF_INET, socket.AF_INET6) or s.type != socket.SOCK_STREAM:
            return None
        local, peer = s.getsockname()[0], s.getpeername()[0]
        if local in LOOPBACK_ADDRS:
            return "loopback", None
        if wg_ip and local in (wg_ip, f"::ffff:{wg_ip}"):
            return "wg", peer.removeprefix("::ffff:")
        return None
    except OSError:
        return None
    finally:
        s.close()


def _systemd_socket(family, kind, fallback):
    fds = int(os.environ.get("LISTEN_FDS", "0")) if os.environ.get("LISTEN_PID") == str(os.getpid()) else 0
    return socket.fromfd(3, family, kind) if fds else fallback()


def _systemd_listeners() -> list[tuple[str, socket.socket]]:
    """All sockets passed by systemd, with their FileDescriptorName (loopback | tunnel)."""
    if os.environ.get("LISTEN_PID") != str(os.getpid()):
        return []
    n = int(os.environ.get("LISTEN_FDS", "0"))
    names = (os.environ.get("LISTEN_FDNAMES") or "").split(":")
    out = []
    for i in range(n):
        fd = 3 + i
        probe = socket.socket(fileno=fd)            # learn family/type without creating a socket
        fam, kind = probe.family, probe.type
        probe.detach()
        out.append((names[i] if i < len(names) and names[i] else "loopback", socket.fromfd(fd, fam, kind)))
    return out


def _http_handler(call, front_config, console_dir: Path, touch, log_line, via: str = "loopback"):
    """HTTP handler shared by the front and the single-process server. `call(req) -> (code, body)`."""
    on_their_way = arrivals.Arrivals()

    class H(BaseHTTPRequestHandler):
        server_version = "paas"
        timeout = 30                              # slow or stuck clients cannot hold a worker (review BR-18)
        sys_version = ""

        def log_message(self, fmt, *args):  # never log tokens (they are only in headers)
            log_line(urlsplit(self.path).path, args[1] if len(args) > 1 else "")

        def address_string(self):           # unix-socket peers have no address; device addresses are not logged
            return via

        def send(self, code, body: bytes, ctype="application/json", extra=None, cache=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
            self.send_header("Cache-Control", cache or ("no-store" if ctype == "application/json" else "no-cache"))
            if via == "tunnel":                   # reached from the internet: HTTPS only, never indexed
                self.send_header("Strict-Transport-Security", "max-age=31536000")
                self.send_header("X-Robots-Tag", "noindex, nofollow")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def err(self, code, msg):
            self.send(code, json.dumps({"error": msg}).encode())

        def plain_http(self) -> bool:
            """Through the tunnel, a request the visitor sent over plain HTTP is answered with a redirect (GET)
            or refused (anything else, its body already crossed the network in clear)."""
            if via != "tunnel" or '"scheme":"http"' not in (self.headers.get("Cf-Visitor") or "").replace(" ", ""):
                return False
            host = (self.headers.get("Host") or "").lower()
            if self.command not in ("GET", "HEAD") or not host_allowed(host, set(front_config()["allowed_hosts"])):
                self.err(403, "HTTPS required")
                return True
            self.send(308, b"", "text/plain", {"Location": f"https://{host}{urlsplit(self.path).path or '/'}"})
            return True

        def forward(self, method, body: bytes = b""):
            u = urlsplit(self.path)
            req = {"method": method, "path": u.path, "query": {k: v[0] for k, v in parse_qs(u.query).items()},
                   "headers": {k: self.headers.get(k) for k in FORWARD_HEADERS if self.headers.get(k) is not None},
                   "cf": any(self.headers.get(h) for h in CF_HEADERS), "body": body, "via": via,
                   **({"peer": self.client_address[0]} if via == "wg" and self.client_address else {})}
            try:
                code, out, *rest = call(req, self.connection)
            except (OSError, ValueError, ConnectionError):
                return self.err(503, "console back end unavailable - retry in a moment")
            meta = rest[0] if rest and isinstance(rest[0], dict) else {}
            ctype = meta.get("type") if meta.get("type") in PASS_TYPES else "application/json"
            extra = {k: str(v)[:2048] for k, v in (meta.get("headers") or {}).items()
                     if k in PASS_HEADERS and "\r" not in str(v) and "\n" not in str(v)}
            self.send(code, out, ctype, extra, cache="no-store" if meta else None)

        def do_GET(self):
            touch()
            if self.plain_http():
                return
            u = urlsplit(self.path)
            host = (self.headers.get("Host") or "").lower()
            if u.path in STATIC and host not in set(front_config().get("mcp_hosts") or ()):
                # static assets hold no data, but a foreign Host still gets nothing (DNS rebinding); the remote MCP
                # name serves no page at all (the broker answers it)
                if not host_allowed(host, set(front_config()["allowed_hosts"])):
                    return self.err(421, "unexpected Host header")
                name, ctype = STATIC[u.path]
                try:
                    raw = (console_dir / name).read_bytes()
                    cache = None
                    if name == "index.html":
                        raw = versioned(raw, console_dir)
                    elif parse_qs(u.query).get("v", [""])[0] == asset_version(console_dir, name):
                        cache = "public, max-age=31536000, immutable"   # this URL names exactly this content
                    if "gzip" in (self.headers.get("Accept-Encoding") or "") and len(raw) > 1024 and not name.endswith(".woff2"):
                        return self.send(200, gz(name, raw), ctype, {"Content-Encoding": "gzip", "Vary": "Accept-Encoding"},
                                         cache=cache)
                    return self.send(200, raw, ctype, {"Vary": "Accept-Encoding"}, cache=cache)
                except OSError:
                    return self.err(404, "console assets not installed")
            self.forward("GET")

        def do_POST(self):
            touch()
            if self.plain_http():
                return
            u = urlsplit(self.path)
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return self.err(400, "bad Content-Length")
            if n < 0 or n > BODY_MAX.get(u.path, BODY_DEFAULT):
                return self.err(413, "body too large")
            raw = on_their_way.body(self, n)
            if raw is None:                            # it stopped sending, or sent so slowly that others needed the place
                with contextlib.suppress(OSError):
                    self.err(408, "the request did not arrive")
                return
            try:
                raw.decode("utf-8")
            except UnicodeDecodeError:
                return self.err(400, "body must be UTF-8 JSON")
            self.forward("POST", raw)

        def do_HEAD(self):
            self.do_GET()

    return H


class _TLSServer(arrivals.Server):
    """TLS handshake in the worker thread, so a slow client never blocks accept()."""
    tls, plain = None, False

    def finish_request(self, request, client_address):
        request.settimeout(30)
        try:
            request = self.tls.wrap_socket(request, server_side=True)
        except (OSError, ValueError):
            return
        try:
            self.RequestHandlerClass(request, client_address, self)
        finally:
            self.shutdown_request(request)                         # the one the caller closes has nothing in it any more

    def handle_error(self, request, client_address):
        import ssl
        if not isinstance(sys.exception(), ssl.SSLEOFError):       # who left before the answer, as it is called over TLS
            super().handle_error(request, client_address)


def tls_context(cred_dir: str | None):
    """Server TLS context from systemd credentials (tls.crt, tls.key), or None when not installed."""
    import ssl
    if not cred_dir or not (Path(cred_dir) / "tls.crt").exists() or not (Path(cred_dir) / "tls.key").exists():
        return None
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(Path(cred_dir) / "tls.crt"), str(Path(cred_dir) / "tls.key"))
    return ctx


def _wrap(sock: socket.socket, handler, tls=None):
    """An HTTP server around an existing listener (the front may not create inet sockets at all:
    RestrictAddressFamilies=AF_UNIX)."""
    import socketserver
    cls = _TLSServer if tls else arrivals.Server
    srv = cls.__new__(cls)
    if tls:
        srv.tls = tls
    socketserver.BaseServer.__init__(srv, ("127.0.0.1", 0), handler)
    srv.socket = sock
    srv.server_name, srv.server_port = "localhost", 0
    srv.daemon_threads = True
    return srv


def _http_server(port: int, handler):
    sock = _systemd_socket(socket.AF_INET, socket.SOCK_STREAM, lambda: None)
    if sock is None:
        srv = arrivals.Server(("127.0.0.1", port), handler)
        return srv
    return _wrap(sock, handler)


def _idle_exit(srv, last, idle):
    def watch():
        while True:
            time.sleep(15)
            if idle and time.time() - last() > idle:
                srv.shutdown()
                return
    threading.Thread(target=watch, daemon=True).start()


def serve(pctl, intel, *, port: int = 7070, idle: int = 600, console_dir: Path, allowed_hosts: set[str]) -> int:
    """Single process (root): `pctl serve --port N` for tests and development."""
    broker = Broker(pctl, intel, allowed_hosts)
    cfg = broker.front_config()
    log = lambda path, status: sys.stderr.write(json.dumps({"msg": "console", "path": path, "status": status}) + "\n")
    srv = _http_server(port, _http_handler(lambda req, conn=None: broker.handle(req), lambda: cfg, console_dir,
                                           lambda: None, log))
    threading.Thread(target=broker.warm_forever, daemon=True).start()
    _idle_exit(srv, lambda: broker.last, idle)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()                  # an idle exit closes its listener instead of leaving it to the GC
    return 0


def serve_front(*, port: int = 7070, idle: int = 600, console_dir: Path, broker_path: str = BROKER_SOCKET) -> int:
    """Unprivileged HTTP front (paas-console.service, User=paas-console, no capabilities): parses HTTP,
    serves the static console and relays API requests to the root broker over a unix socket. It never
    reads tokens, keys, state or the Docker socket; a bug here yields at most what a live session's
    token allows, never root (review BR-07). Imports nothing from pctl."""
    def call(req, conn=None):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(3700)                       # a backup verify may take long; the client holds the request
            s.connect(broker_path)
            _send_origin(s, conn)
            _send_frame(s, req)
            resp = _recv_frame(s, 64 * 1024 * 1024)
        return int(resp["code"]), resp["body"].encode(), resp.get("meta") or {}

    cache = {"at": 0.0, "cfg": {"allowed_hosts": []}}

    def front_config():
        if time.time() - cache["at"] > 60:
            with contextlib.suppress(OSError, ValueError, ConnectionError, KeyError):
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(10)
                    s.connect(broker_path)
                    _send_origin(s, None)
                    _send_frame(s, {"op": "config"})
                    cache["cfg"], cache["at"] = _recv_frame(s, REQ_MAX)["config"], time.time()
        return cache["cfg"]

    last = [time.time()]
    touch = lambda: last.__setitem__(0, time.time())
    log = lambda path, status: sys.stderr.write(json.dumps({"msg": "console", "path": path, "status": status}) + "\n")
    listeners = _systemd_listeners()
    if not listeners:                                   # development: one loopback listener
        srv = arrivals.Server(("127.0.0.1", port), _http_handler(call, front_config, console_dir, touch, log))
        servers = [srv]
    else:                       # loopback (SSH), tunnel and WireGuard listeners, told apart by fd name
        tls = tls_context(os.environ.get("CREDENTIALS_DIRECTORY"))
        servers = []
        for name, sock in listeners:
            via = name if name in ("tunnel", "wg") else "loopback"
            if via == "wg" and not tls:     # never plain HTTP on the WireGuard listener
                log("/", "wg listener skipped: no TLS certificate (pctl access tls)")
                continue
            servers.append(_wrap(sock, _http_handler(call, front_config, console_dir, touch, log, via),
                                 tls if via == "wg" else None))
    for extra in servers[1:]:
        threading.Thread(target=extra.serve_forever, daemon=True).start()
    _idle_exit(servers[0], lambda: last[0], idle)
    try:
        servers[0].serve_forever()
    finally:
        for extra in servers[1:]:
            extra.shutdown()
        for one in servers:
            one.server_close()              # an idle exit closes its listeners instead of leaving them to the GC
    return 0


def broker_handler(broker, pctl, allowed_uids: set[int], trusted_uids: frozenset = frozenset({0})):
    """The broker's side of one connection from the front: who is calling (SO_PEERCRED), where the visitor's
    connection came from (origin_of), one framed request, one framed answer. Only a trusted caller (root's own
    tools) may state the origin without passing the connection."""
    import socketserver
    import struct

    class Conn(socketserver.BaseRequestHandler):
        def handle(self):
            cred = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _pid, uid, _gid = struct.unpack("3i", cred)
            if uid not in allowed_uids:
                pctl.log("warn", "console broker: refused peer", uid=uid)
                return
            self.request.settimeout(30)
            fd = None
            try:
                fd = _recv_origin(self.request)
                req = _recv_frame(self.request, REQ_MAX)
                if req.get("op") != "config" and (fd is not None or uid not in trusted_uids):
                    # the front's word is not enough for where a request came from (review of BR-07): a front that
                    # is not trustworthy could otherwise claim an admin device's WireGuard address
                    found = origin_of(fd, broker.wg_ip()) if fd is not None else None
                    if not found:
                        pctl.log("warn", "console broker: request without a verifiable origin", claimed=str(req.get("via"))[:16])
                        req = None
                    else:
                        if (req.get("via") or "loopback") != found[0] or (found[0] == "wg" and req.get("peer") != found[1]):
                            pctl.log("warn", "console broker: the front's origin differs from the kernel's",
                                     claimed=str(req.get("via"))[:16], seen=found[0])
                        req = {**req, "via": found[0], "peer": found[1]}
                        if found[1] is None:
                            req.pop("peer", None)
            except (OSError, ValueError, ConnectionError):
                return
            finally:
                if fd is not None:
                    os.close(fd)
            self.request.settimeout(None)
            if req is None:
                with contextlib.suppress(OSError):
                    _send_frame(self.request, {"code": 403, "body": json.dumps({"error": "request origin not verifiable"})})
                return
            if req.get("op") == "config":
                return _send_frame(self.request, {"config": broker.front_config()})
            code, body, *rest = broker.handle(req)
            with contextlib.suppress(OSError):
                _send_frame(self.request, {"code": code, "body": body.decode(), **({"meta": rest[0]} if rest else {})})

    return Conn


def serve_broker(pctl, intel, *, idle: int = 600, allowed_hosts: set[str], path: str = BROKER_SOCKET,
                 front_user: str = "paas-console") -> int:
    """Root broker (paas-console-broker.service, socket-activated unix socket, group paas-console 0660).
    Only the front's uid (or root) may talk to it (SO_PEERCRED), one framed JSON request per connection."""
    import pwd
    import socketserver
    if os.environ.get("PAAS_HOSTCTL"):
        import hostctl      # systemd's bus is hidden from the broker: systemctl/systemd-run go through the helper
        hostctl.install_client()
    broker = Broker(pctl, intel, allowed_hosts)
    try:
        allowed_uids = {0, pwd.getpwnam(front_user).pw_uid}
    except KeyError:
        allowed_uids = {0}

    Conn = broker_handler(broker, pctl, allowed_uids)

    class Srv(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True

    sock = _systemd_socket(socket.AF_UNIX, socket.SOCK_STREAM, lambda: None)
    if sock is not None:
        srv = Srv(path, Conn, bind_and_activate=False)
        srv.socket.close()
        srv.socket = sock
    else:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        srv = Srv(path, Conn)
    threading.Thread(target=broker.warm_forever, daemon=True).start()
    _idle_exit(srv, lambda: broker.last, idle)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()                  # an idle exit closes its listener instead of leaving it to the GC
    return 0


def main(argv: list[str] | None = None) -> int:
    """The unprivileged front: paas-console-front front [--port N] [--idle S] [--assets DIR] (pctl/entry.py)."""
    import argparse
    ap = argparse.ArgumentParser(prog="paas-console-front")
    ap.add_argument("mode", choices=["front"])
    ap.add_argument("--port", type=int, default=7070)
    ap.add_argument("--idle", type=int, default=600)
    # beside pctl/, in a checkout as in an installed release (host/releases.sh)
    ap.add_argument("--assets", default=str(Path(__file__).resolve().parent.parent / "console"))
    ap.add_argument("--broker", default=BROKER_SOCKET)
    a = ap.parse_args(argv)
    return serve_front(port=a.port, idle=a.idle, console_dir=Path(a.assets), broker_path=a.broker)


if __name__ == "__main__":      # a checkout: python3 -I pctl/console.py front ... (installed: pctl/entry.py)
    sys.exit(main())
