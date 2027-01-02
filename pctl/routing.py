"""What the proxy is told: its configuration, the files it reads the live address of each app from, and how a change is
checked from outside."""
from __future__ import annotations

import contextlib
import html
import http.client
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import otlp

LIVE_MOUNT = "/srv/live"          # live route files inside the proxy container (read-only bind mount)
# The visitor's address, as apps written for Vercel or Netlify expect it in X-Forwarded-For (both platforms overwrite
# that header). Through the tunnel the header arrives as "<whatever the visitor sent>, <visitor>": Cloudflare appends,
# so an app reading the first entry (a migrated app's rate limits did) trusted a value the visitor chose (measured
# 2026-12-03). Cloudflare overwrites Cf-Connecting-Ip on every request and only Cloudflare reaches the tunnel, so
# when that header is present it is the visitor. Non-terminal: it rewrites the request and the app route follows.
# Requests without it (a local operator on the socket) keep Caddy's default handling.
CLIENT_IP_ROUTE = {
    "match": [{"header": {"Cf-Connecting-Ip": ["*"]}}],
    "handle": [{"handler": "headers", "request": {"set": {
        "X-Forwarded-For": ["{http.request.header.Cf-Connecting-Ip}"],
        "X-Real-Ip": ["{http.request.header.Cf-Connecting-Ip}"],
    }}}],
}
# With `pctl telemetry` on: a request without a trace gets one (W3C Trace Context, from the random id that the proxy has for it), so that the spans of
# the app itself become parts of what the front door sends (otlp.py reads it from the access log). A visitor's own trace is left as it is. Written
# with what every Caddy has: its own tracing would send by itself, from inside the container
TRACE_ROUTES = [
    {"match": [{"not": [{"header_regexp": {"Traceparent": {"pattern": "^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$"}}}]}],
     "handle": [{"handler": "headers", "request": {"set": {"Traceparent": ["{http.request.uuid}"]}, "replace": {"Traceparent": [
         {"search_regexp": "^(.{8})-(.{4})-(.{4})-(.{4})-(.{12})$", "replace": "00-$1$2$3$4$5-$4$5-01"}]}}}]},
    {"handle": [{"handler": "log_append", "key": "trace", "value": "{http.request.header.Traceparent}"}]},
]
# Shared-cache directives meant for a CDN, sent with no browser lifetime: Next.js answers ISR pages and their RSC
# payloads (?_rsc=) with "s-maxage=N, stale-while-revalidate=M". Browsers ignore s-maxage but honour
# stale-while-revalidate, so after a deploy Chrome served RSC payloads of the previous build from its own cache for
# up to M seconds; they name chunks the new build no longer has ("module factory is not available") and replay
# old redirects (measured 2026-12-04: 13 of 30 admin RSC requests answered from the browser cache). Vercel and
# Netlify both keep these directives for their CDN and send browsers "public, max-age=0, must-revalidate"; the
# front door does the same for a value made only of public, s-maxage, stale-while-revalidate and stale-if-error,
# with stale-while-revalidate present. Any other value (one with max-age, private, no-store, immutable...) is the
# app's own browser policy and passes unchanged. RE2 syntax (Caddy); no braces, which Caddy reads as placeholders.
_SHARED_ONLY = r"(?:public|s-maxage=\d+|stale-if-error=\d+)"
BROWSER_SWR_RE = (r"(?i)^\s*(?:" + _SHARED_ONLY + r"\s*,\s*)*stale-while-revalidate(?:=\d+)?(?:\s*,\s*"
                  + _SHARED_ONLY + r")*\s*,?\s*$")
BROWSER_REVALIDATE = "public, max-age=0, must-revalidate"


# How a request gets to its app (`to_app`). The first try goes out on a connection that an earlier request left open, or on a new one. When it
# found nobody there, because the app or that copy of it is just starting, a second part waits for it: for five seconds it tries each
# quarter of one, another copy or the address where the app is by then. What did reach the app and got no answer is not repeated (the
# matcher matches nothing): up to 0.26 each GET was, for five seconds. One that ends the process ended it six times (twice is the most now),
# and enough for the watchdog's rollback; the other visitors waited, and 187 of 1257 got 502 (R14-247).
PATIENCE = {"try_duration": "5s", "try_interval": "250ms", "retry_match": [{"not": [{"path": ["*"]}]}]}
# A connection is left open for a quarter of a second only, so that it is always the proxy that ends it. Many servers do so themselves,
# gunicorn after 2 seconds, Node and uvicorn after 5, and a POST sent at that moment got 502 (R14-249). At four requests a second and
# more they stay open all the same; below that a new one for each costs nothing that anybody sees. An address that is gone does not
# answer at all: two seconds are enough for the kernel to ask a second time, where a server's queue was full at the first.
KEPT = {"protocol": "http", "dial_timeout": "2s", "keep_alive": {"idle_timeout": "250ms"}}
# The part that waits opens a new connection each time. The proxy's HTTP client sends a GET again by itself when a connection that was used
# before ends without an answer; if the process ended, that looks like nobody there, and the request comes here, once.
FRESH = {"protocol": "http", "dial_timeout": "2s", "keep_alive": {"enabled": False}}
NOBODY = "^(dial |no upstreams available$)"          # the message when there was no connection: nothing was sent
# With copies: one that takes no connection is left out for half a second. Only the part that waits says so, the first try goes by what it
# said. Any answer that did not come counted until 0.26, for ten seconds: with one address of an app that closes the connection, asked for five
# times a second, both copies were always left out, and 443 of 567 other requests got 503. The proxy keeps this, and how many requests each
# copy has, by the text of `dial` as it stands in its configuration, not by the address it stands for: with the same names for all apps, one
# whose copies were down took every other app with copies out (R14-246).
SAYS, GOES_BY = {"max_fails": 1, "fail_duration": "500ms"}, {"max_fails": 1}


def to_app(dials: list, headers: dict | None = None, balance: dict | None = None, copies: bool = False, waited: dict | None = None) -> dict:
    """The proxy's way to whatever answers on `dials`: see PATIENCE. `waited`: the headers of an answer that was waited for, if others."""
    def part(transport: dict, patience: dict, memory: dict, headers: dict | None) -> dict:
        return {"handler": "reverse_proxy", "transport": transport, "upstreams": [{"dial": d} for d in dials],
                "load_balancing": {**patience, **({"selection_policy": balance} if balance else {})},
                **({"health_checks": {"passive": memory}} if copies else {}),
                # route-set changes still reload the whole config; without this Caddy closes all
                # WebSocket/streaming connections of *all* apps on each reload
                "stream_close_delay": "5m", **({"headers": headers} if headers else {})}
    return {"handler": "subroute", "routes": [{"handle": [part(KEPT, {}, GOES_BY, headers)]}], "errors": {"routes": [
        {"match": [{"vars_regexp": {"{http.error.message}": {"pattern": NOBODY}}}], "handle": [part(FRESH, PATIENCE, SAYS, waited or headers)],
         "terminal": True},
        {"handle": [{"handler": "error", "error": "{http.error.message}", "status_code": "{http.error.status_code}"}]}]}}


def _answer(release: str) -> dict:
    """The headers of an app's answer: which release gave it, and a CDN-only cache lifetime that never becomes a browser one."""
    return {"response": {"set": {"X-Paas-Release": [release]},
                         "replace": {"Cache-Control": [{"search_regexp": BROWSER_SWR_RE, "replace": BROWSER_REVALIDATE}]}}}


def live_name(pctl, key: str) -> str:
    """'app/env' -> 'app.env' (names are validated: no dots, no slashes, no traversal)."""
    name = key.replace("/", ".", 1)
    if not pctl.LIVE_NAME_RE.match(name):
        raise pctl.PctlError(f"invalid route key {key!r}")
    return name


EDGE_SOCKET_IN = "/run/edge/http.sock"        # the proxy's only public listener (inside its container)


HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}\Z")


def access_log_encoder(pctl, drop, previews: bool = False) -> dict:
    """The access log's encoder. Request headers named in platform.edge_log_drop_headers (a shared secret the CDN adds
    to every request, for example) are deleted from each logged request; the proxy still passes them to the app.
    Caddy logs header names in Go's canonical form, so the filter uses that form whatever the setting's case. A name
    that is not a header name fails the render: a typo must never leave a secret in the log unnoticed.
    With previews routed, the pass in a preview's opening link (PREVIEW_PASS_PATH) is masked in the logged URI.
    Cookies, where the pass travels afterwards, are never logged (Caddy redacts them unless log_credentials)."""
    names = set()
    for h in drop or []:
        if not isinstance(h, str) or not HEADER_NAME_RE.match(h):
            raise pctl.PctlError(f"platform.edge_log_drop_headers: {h!r} is not a header name")
        names.add("-".join(part[:1].upper() + part[1:].lower() for part in h.split("-")))
    if not names and not previews:
        return {"format": "json"}
    fields = {f"request>headers>{n}": {"filter": "delete"} for n in sorted(names)}
    if previews:
        fields["request>uri"] = {"filter": "regexp", "regexp": re.escape(pctl.PREVIEW_PASS_PATH) + r"[^/?#]*",
                                 "value": pctl.PREVIEW_PASS_PATH + "REDACTED"}
    return {"format": "filter", "wrap": {"format": "json"}, "fields": fields}


PREVIEW_COOKIE_MAX_AGE = 7 * 86400


PREVIEW_LOCKED = ("<!doctype html><meta charset=utf-8><meta name=robots content=noindex><title>Private</title>"
                  "<body style=\"font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:15vh auto;padding:0 1rem\">"
                  "<h1 style=\"font-size:1.3rem\">This app is private</h1><p>Open it from Bridge: the app's page has an "
                  "Open button (previews are listed on its Deployments card).</p>\n")


def preview_gate_routes(pctl, hosts: list[str], gate: str) -> list[dict]:
    """The opening link: sets the pass cookie and sends the browser to the preview's front page."""
    return [{"match": [{"host": hosts, "path": [pctl.PREVIEW_PASS_PATH + gate]}],
             "handle": [{"handler": "static_response", "status_code": 303, "headers": {
                 "Location": ["/"], "Cache-Control": ["no-store"], "Referrer-Policy": ["no-referrer"],
                 "Set-Cookie": [f"{pctl.PREVIEW_COOKIE}={gate}; Path=/; Max-Age={PREVIEW_COOKIE_MAX_AGE}; HttpOnly; Secure; "
                                "SameSite=Lax"]}}],
             "terminal": True}]


def render_caddy(pctl, ctx, routes: dict, live: bool = False) -> dict:
    """Pure function: routes table -> full Caddy JSON config.

    The proxy listens on a unix socket only (front door: paas-edge.socket on 127.0.0.1:8080 ->
    systemd-socket-proxyd -> this socket), plus its own container loopback for the health check. It has
    no listener on any Docker network, so app containers cannot reach it at all (stronger than the
    former remote-address filter for internal hosts), and the front door does not depend on Docker's
    port publishing, which disappears for ~0.6 s whenever dockerd restarts (measured, T22).
    Every peer of the socket is a host process (the tunnel or a local operator): it may set X-Forwarded-*.
    live: upstream and release come from per-route files read on every request (the release once, when
    it arrives; the upstream at each try), so a release switch is an atomic file swap - no proxy
    reload, no reset connections, no cancelled upstream dials. The config then only changes when the
    set of routes or hosts changes.
    """
    health = {
        "match": [{"path": ["/__paas/health"]}],
        "handle": [{"handler": "static_response", "status_code": 200, "body": "ok"}],
        "terminal": True,
    }
    http_routes = [health, CLIENT_IP_ROUTE, *(TRACE_ROUTES if otlp.traced(ctx.p) else [])]
    www = ctx.state / "www"
    ops_host = f"ops.{ctx.p['domain']}"
    if (www / "index.html").exists():
        http_routes.append({
            "match": [{"host": [ops_host]}],
            "handle": [{"handler": "file_server", "root": "/srv/www"}],
            "terminal": True,
        })
    http_routes.append({  # no status page generated yet: never fall through to an app route
        "match": [{"host": [ops_host]}],
        "handle": [{"handler": "static_response", "status_code": 403, "body": "forbidden\n"}],
        "terminal": True,
    })
    # data planes with a public name (pctl service expose): only their allowed paths reach the plane's gateway
    app_hosts = {str(h) for r in routes.values() for h in r.get("hosts") or []}
    for pr in pctl.plane_routes(ctx):
        if pr["host"] in app_hosts:          # an app's own host always wins; the plane route is reported by audit
            continue
        if pr.get("stopped"):                # stopped on purpose: say so, instead of a 502 from a gateway that is not there
            http_routes.append({"match": [{"host": [pr["host"]]}],
                                "handle": [{"handler": "static_response", "status_code": 503, "body": "this service is stopped\n",
                                            "headers": {"Cache-Control": ["no-store"]}}],
                                "terminal": True})
            continue
        http_routes += pr["bound"]
        if pr["deny"]:
            http_routes.append({"match": [{"host": [pr["host"]], "path": [d + "*" for d in pr["deny"]]}],
                                "handle": [{"handler": "static_response", "status_code": 404, "body": "not served here\n"}],
                                "terminal": True})
        proxy = to_app([pr["upstream"]])
        if pr.get("read"):                   # read-only sets: GET and HEAD reach the plane, other methods get a 405
            read = [a + "*" for a in pr["read"]]
            http_routes.append({"match": [{"host": [pr["host"]], "path": read, "method": ["GET", "HEAD"]}],
                                "handle": [proxy], "terminal": True})
            http_routes.append({"match": [{"host": [pr["host"]], "path": read}],
                                "handle": [{"handler": "static_response", "status_code": 405,
                                            "headers": {"Allow": ["GET, HEAD"]}, "body": "read only\n"}],
                                "terminal": True})
        if pr["allow"]:                      # never an empty path list: Caddy would read it as "every path"
            http_routes.append({"match": [{"host": [pr["host"]], "path": [a + "*" for a in pr["allow"]]}],
                                "handle": [proxy], "terminal": True})
        http_routes.append({"match": [{"host": [pr["host"]]}],
                            "handle": [{"handler": "static_response", "status_code": 404, "body": "not served here\n"}],
                            "terminal": True})
    # exact hosts first: Caddy takes the first matching route, so a wildcard (*.example.com) never captures a host
    # another app names exactly
    for key in sorted(routes, key=lambda k: (any(str(h).startswith("*.") for h in routes[k].get("hosts") or []), k)):
        r = routes[key]
        n_up = len(pctl.upstreams(r["upstream"]))
        if live:                         # each try reads the address anew: an app that came back on another one is found by those who wait
            f = f"{LIVE_MOUNT}/{live_name(pctl, key)}"
            now = "{file." + f + ".rel}"
            pre, rel = [{"handler": "vars", "paas_rel": now}], "{http.vars.paas_rel}"
            # one file per copy: a switch never reloads the edge, and a new number of copies does not take the old configuration's address away
            dials = ["{file." + f + f".up{i}" + "}" for i in range(1, n_up + 1)]
        else:
            pre, dials, now = [{"handler": "vars", "paas_rel": r["release"]}], pctl.upstreams(r["upstream"]), r["release"]
            rel = now
        if r.get("canary") and not r.get("gate"):      # a weighted, sticky split between two releases (canary.py)
            import canary as _canary
            http_routes.extend(_canary.caddy_routes(r, sorted(r["hosts"]), _answer(r["release"])))
            continue
        gate = r.get("gate")
        if gate is not None and not pctl.PREVIEW_PASS_RE.match(str(gate)):
            raise pctl.PctlError(f"{key}: malformed preview pass")    # never render a gate that any value could open
        if gate:
            http_routes.extend(preview_gate_routes(pctl, sorted(r["hosts"]), gate))
        http_routes.append({
            "match": [{"host": sorted(r["hosts"]), **({"header": {"Cookie": [f"*{pctl.PREVIEW_COOKIE}={gate}*"]}} if gate else {})}],
            # who waited may be answered by the release that came meanwhile (with `recreate`, or a rollback): its id is read then
            "handle": pre + [to_app(dials, _answer(rel), {"policy": "least_conn"} if len(dials) > 1 else None, len(dials) > 1, _answer(now))],
            "terminal": True,
        })
        if gate:                             # no pass cookie: a short page, never the app
            http_routes.append({"match": [{"host": sorted(r["hosts"])}],
                                "handle": [{"handler": "static_response", "status_code": 401, "body": PREVIEW_LOCKED,
                                            "headers": {"Content-Type": ["text/html; charset=utf-8"],
                                                        "Cache-Control": ["no-store"], "X-Robots-Tag": ["noindex"]}}],
                                "terminal": True})
    http_routes.append({"handle": [{"handler": "static_response", "status_code": 404,
                                    "body": "no route\n"}]})
    if ctx.p.get("direct_https"):            # the TLS ingress asks here which names may get a certificate (ingress.py)
        import ingress
        named = app_hosts | {pr["host"] for pr in pctl.plane_routes(ctx)} | ({ops_host} if (www / "index.html").exists() else set())
        http_routes[1:1] = ingress.ask_routes(named)
    return {
        "admin": {"listen": "unix//run/caddy-admin/admin.sock"},
        # access log: a file the proxy writes itself. On stdout it went through dockerd's log pipe, which
        # nobody drains while dockerd is down: after 64 KB every request blocked (measured, 20 s stop).
        "logging": {"logs": {
            "default": {"encoder": {"format": "json"}, "level": "INFO", "exclude": ["http.log.access"]},
            "access": {"encoder": access_log_encoder(pctl, ctx.p.get("edge_log_drop_headers"),
                                                     previews=any(r.get("gate") for r in routes.values())),
                       "include": ["http.log.access"],
                       # 0640: the group bits are the mask of the ACL that lets Bridge's own user read it (its
                       # directory's default ACL, pctl broker-access); Caddy's default 0600 would mask it to nothing
                       "writer": {"output": "file", "filename": "/var/log/edge/access.log", "mode": "0640",
                                  # not compressed: what counts the requests (intel.fold_files), or sends them (telemetry.py), goes on in the
                                  # file it was reading, and one that was packed meanwhile is another file. ("roll_compression" says the same,
                                  # and a proxy from before an upgrade does not know it)
                                  "roll_size_mb": 16, "roll_keep": 4, "roll_gzip": False, "roll_local_time": False}},
        }},
        "apps": {"http": {"servers": {
            "edge": {
                "listen": [f"unix/{EDGE_SOCKET_IN}|0220"],   # owner + group (the front-door relay) may connect
                "automatic_https": {"disable": True},
                "trusted_proxies_unix": True,
                "routes": http_routes,
                "errors": {"routes": _unreached(routes)},
                "logs": {},
            },
            "local": {   # container loopback: the image's health check only
                "listen": ["127.0.0.1:8080"],
                "automatic_https": {"disable": True},
                "routes": [health, {"handle": [{"handler": "static_response", "status_code": 404}]}],
            },
        }}},
    }


UNREACHED = "X-Paas-Unreached"           # of an answer that is the proxy's own: the release it could not reach


# A part that waits ends the moment its configuration is replaced: the proxy then tells everybody in it that nobody answered. Up to 0.27 each
# new app, name or copy did that to the visitors of whichever app was just starting (R15-54). Such a request asks at the front door again, where
# the new configuration answers, and waits there. AGAIN counts the times, so that nothing goes round for ever. The one before is just closing then:
# a connection that it still took it ends without an answer (docs/architecture.md), under load three in a thousand of those who waited. A page is asked
# for once more; what may change something is not, for that end does not tell whether an app had it. Such an end is a 502 like any other: with
# the release's name, and in the log.
AGAIN, WAITED = "X-Paas-Again", r"^([5-9]\d\d\d|\d\d\d\d\d+)(\.|$)"      # WAITED: milliseconds, not less than PATIENCE


def handed_over(told: list[dict]) -> dict:
    return {"match": [{"vars_regexp": {"{http.error.message}": {"pattern": NOBODY}},
                       "not": [{"vars_regexp": {"{http.reverse_proxy.duration_ms}": {"pattern": WAITED}}}, {"header": {AGAIN: ["*1111"]}}]}],
            "handle": [{"handler": "vars", "log_skip": True},                         # the second passage has the line in the access log
                       {"handler": "subroute", "errors": {"routes": [{"handle": [{"handler": "vars", "log_skip": False}]}, *told]}, "routes": [{"handle": [
                           {"handler": "reverse_proxy", "transport": FRESH, "upstreams": [{"dial": f"unix/{EDGE_SOCKET_IN}"}],
                            "load_balancing": {"retries": 1, "retry_match": [{"method": ["GET", "HEAD"]}]},      # no pause: one would end with the configuration
                            "headers": {"request": {"set": {AGAIN: ["{http.request.header." + AGAIN + "}1"]}}}, "stream_close_delay": "5m"}]}]}],
            "terminal": True}


def _unreached(routes: dict) -> list[dict]:
    """What the proxy says itself when it does not get through to a release (a 502, after five seconds of trying) names that release. It had
    no label up to 0.26, and the platform's numbers go by the label: while every visitor got 502, `pctl signals`, Bridge, the
    metrics and the judgement of a canary saw no error, and no request either (R14-245)."""
    def say(label: str) -> list[dict]:
        return [{"handler": "static_response", "status_code": "{http.error.status_code}", "headers": {UNREACHED: [label]}}]
    split = sorted(h for r in routes.values() if r.get("canary") and not r.get("gate") for h in r.get("hosts") or [])
    told = [*([{"match": [{"host": split}], "handle": say("{paas_served}"), "terminal": True}] if split else []),
            {"match": [{"vars_regexp": {"{http.vars.paas_rel}": {"pattern": "."}}}], "handle": say("{http.vars.paas_rel}"), "terminal": True}]
    return [handed_over(told), *told]


def live_routing(pctl, ctx) -> bool:
    """The running proxy has the live-route directory mounted (edge compose >= 0.3)."""
    p = pctl.run(["docker", "inspect", "-f", "{{range .Mounts}}{{.Destination}} {{end}}", ctx.p["proxy_container"]],
            check=False)
    return p.returncode == 0 and LIVE_MOUNT in p.stdout.split()


def write_live(pctl, ctx, routes: dict) -> list[str]:
    with pctl.live_lock(ctx):
        return _write_live(pctl, ctx, routes)


def _write_live(pctl, ctx, routes: dict) -> list[str]:
    """Release label first, then upstream: a request that lands between the two renames is served
    by the old release and labelled with the new one; never the reverse."""
    d = ctx.state / "caddy" / "live"
    names = []
    for key in sorted(routes):
        name = live_name(pctl, key)
        names.append(name)
        for ext, value in live_values(pctl, routes[key]):
            path = d / f"{name}.{ext}"
            if pctl.read_text(path) == value:          # bounded, non-blocking
                continue
            pctl.write_atomic(path, value, mode=0o644)
    return names


def live_values(pctl, route: dict) -> list[tuple[str, str]]:
    """The live files of a route, in the order they are written: the release label first, then one for each copy, .up1 .. .upN, which the edge
    dials, then all of them in .up, for whoever asks what is served. The edge read .up itself where there was one copy, up to 0.27: from
    the moment a second was written there until the configuration for two was loaded, nobody reached the app (R15-54)."""
    ups = pctl.upstreams(route["upstream"])
    return [("rel", route["release"]), *((f"up{i}", u) for i, u in enumerate(ups, 1)), ("up", route["upstream"])]


def apply_routes(pctl, ctx, routes: dict) -> None:
    live = pctl.live_routing(ctx)
    config = pctl.render_caddy(ctx, routes, live=live)
    body = pctl.canonical(config)
    keep = write_live(pctl, ctx, routes) if live else None   # files must exist before a config refers to them

    def applied() -> None:             # after the load: cut off between the two, the files said what the proxy never got
        pctl.write_atomic(ctx.state / "routes.json", json.dumps(routes, indent=2, sort_keys=True))
        pctl.write_atomic(ctx.state / "caddy" / "caddy.json", body, mode=0o644)
    sock = ctx.run / "caddy-admin" / "admin.sock"
    import stat as _stat
    if sock.is_symlink() or (sock.exists() and not _stat.S_ISSOCK(os.lstat(sock).st_mode)):
        raise pctl.PctlError("proxy admin socket is not a socket (tampering?)")
    if not sock.exists():
        pctl.log("warn", "proxy admin socket missing; config written, will load on proxy start")
        return applied()
    conn = pctl.UnixHTTPConnection(str(sock))
    conn.request("POST", "/load", body=body, headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    text = resp.read().decode(errors="replace")
    conn.close()
    if resp.status != 200:
        raise pctl.PctlError(f"proxy rejected config ({resp.status}): {text[:400]}")
    applied()
    if keep is not None:   # routes removed from the config: drop their files only after the load
        for f in (ctx.state / "caddy" / "live").glob("*.*"):
            if f.name.rsplit(".", 1)[0] not in keep and not f.name.startswith("."):
                f.unlink(missing_ok=True)


def restore_routes(pctl, ctx, app: str, env: str, why: str) -> str | None:
    """Put the edge back to what active.json says. None when that was done; otherwise what went wrong, which the
    caller reports (§14 of the 0.24 review's directive: up to 0.24 every caller suppressed the failure, so a failed
    deploy said "previous release keeps serving" while the edge could still send visitors to the release that was
    being taken away). The reconcile timer re-renders a proxy config that differs from active.json."""
    try:
        pctl.apply_routes(ctx, pctl.routes_from_state(ctx))
        return None
    except Exception as e:  # noqa: BLE001 - reported, never hidden
        err = f"{type(e).__name__}: {str(e)[:200]}"
        with contextlib.suppress(Exception):
            pctl.log("error", "the edge could not be put back to the release active.json names", app=app, env=env,
                why=why, error=err)
        with contextlib.suppress(Exception):
            ctx.event("edge.routes_not_restored", app=app, env=env, why=why, error=err)
        return err


def routes_table(pctl, ctx) -> dict:
    return pctl.routes_from_state(ctx)


def plane_routes(ctx) -> list[dict]:
    """Public names of Supabase-kind data planes and of stores of buckets (pctl service create/configure --public-host): host, the
    gateway's fixed address on the service's public network, and the path sets allowed through. Of a store that is all of S3's: it answers
    nobody without a signature, but for a bucket whose own policy says so. Hosts outside the allowed domains, or on the platform's own
    reserved names, are never served."""
    base = ctx.state / "services"
    files = sorted(f for f in base.glob("*/service.json") if not f.parent.name.startswith(".")) if base.is_dir() else []
    if not files:
        return []
    import objectstore
    import supabase as _sb
    import services as _svcmod
    out, domains = [], _svcmod.allowed_domains(ctx)
    for f in files:
        svc = __import__("svcrecord").peek(ctx, f.parent.name)
        host, store = _sb.public_host(svc), svc.get("kind") == "s3"
        ip = objectstore.public_ip(svc) if store else _sb.public_gw_ip(svc)
        if not host or not ip or not store and (svc.get("kind") != "supabase" or "gw" not in (svc.get("components") or [])):
            continue
        if not any(host.endswith("." + d) for d in domains) or host == f"ops.{ctx.p['domain']}".lower():
            continue
        if store:
            out.append({"service": svc["name"], "host": host, "network": objectstore.public_network(svc), "upstream": f"{ip}:{objectstore.PORT}", "bound": [],
                        "allow": ["/"], "read": [], "deny": [objectstore.HEALTH], "stopped": bool(svc.get("stopped"))})
            continue
        sets = [_sb.PUBLIC_PATHS[x] for x in (svc["public"].get("paths") or _sb.PUBLIC_PATHS_DEFAULT) if x in _sb.PUBLIC_PATHS]
        allow = sorted({a for x in sets for a in x["allow"]})
        read = sorted({a for x in sets for a in x.get("read") or []} - set(allow))   # a full allow wins
        deny = sorted({d for x in sets for d in x["deny"]})
        if allow or read:
            out.append({"service": svc["name"], "host": host, "network": _sb.public_network(svc),
                        "upstream": f"{ip}:{_sb.COMPONENTS['gw']['port']}", "bound": _sb.data_bound(host, allow + read), "allow": allow, "read": read, "deny": deny,
                        "stopped": bool(svc.get("stopped"))})
    return out


def publish_planes(pctl, ctx) -> list[str]:
    """Attach the edge proxy to each exposed plane's public network, then reload the routes."""
    proxy, done = ctx.p["proxy_container"], []
    if pctl.container_running(proxy):
        nets = pctl.inspect([proxy])[0]["NetworkSettings"]["Networks"]
        for pr in pctl.plane_routes(ctx):
            if pr["network"] not in nets and pctl.run(["docker", "network", "inspect", pr["network"]], check=False).returncode == 0:
                pctl.run(["docker", "network", "connect", pr["network"], proxy])
            done.append(pr["host"])
    pctl.apply_routes(ctx, pctl.routes_table(ctx))
    return done


def probe_canary(pctl, ctx, host: str, path: str, timeout: float = 5) -> tuple[int, str]:
    """GET through the edge as a browser that opted into the canary (canary.py)."""
    return pctl.probe(ctx, host, path, timeout, cookie="paas_canary=always")


class _StaysHere(urllib.request.HTTPRedirectHandler):
    """An app may answer with a redirect. One to its own host is followed through the edge, by whatever scheme it names;
    any other is its answer. It is never a way out of the edge: the request is root's and carries a preview's pass."""

    def __init__(self, edge: str, host: str) -> None:
        self.edge, self.host = edge, host.lower()

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        to = urllib.parse.urlsplit(newurl)
        if not newurl.startswith(self.edge + "/") and (to.hostname or "").lower() != self.host:
            return None
        there = self.edge + urllib.parse.urlunsplit(("", "", to.path or "/", to.query, ""))
        return None if there == req.full_url else super().redirect_request(req, fp, code, msg, headers, there)


GIVEN_UP = 20            # seconds after which a release that takes no connection is not asked again
NOT_YET = (502, 503, 504)       # what a program says that is still starting, or a proxy inside the app of what is behind it


def proven(pctl, ctx, spec: dict, ask, began: float | None = None) -> str:
    """Whether what `ask` gets through the edge (status, release) is this release's answer: "", or what came instead, and why where that can be told.
    Each try takes five seconds where nobody takes the connection: a program that listens for itself alone, the commonest mistake of a new
    app, held the platform's lock for two minutes, and its owner read "status=0" (R14-251). An app that answers with an error as long as its own
    database sets itself up is asked again until that is there (R14-271): WordPress does. `began`: no visitor is sent to it yet, and its containers
    were started then. One that says "not yet" has the time that it may take to come up."""
    import comeup
    import reach
    t0, why, tries, coming, waits = time.monotonic(), "", 20, None, False
    until = None if began is None else began + float(spec["env_config"]["wait_timeout"])
    while tries:
        status, served = ask()
        if answers(status) and served == spec["release"]:
            return ""
        past = time.monotonic() - t0
        if past > GIVEN_UP and (why := reach.why_not(pctl, ctx, spec)):
            break
        if status in NOT_YET and served == spec["release"] and until and (left := until - time.monotonic()) > 0:
            if not waits:
                pctl.step(ctx, "start", f"it is healthy and answers with status {status}, not yet: waiting for it (<= {left:.0f}s)")
                waits = True
            time.sleep(1)
            continue
        if status >= 500 and served == spec["release"] and past < float(spec["env_config"]["wait_timeout"]):
            if coming is None:
                coming, told = comeup.missing(pctl, spec["project"], spec["meta"]["route_service"]), False
            if parts := coming():
                if not told:
                    pctl.step(ctx, "switch", f"it answers with status {status}, and {' and '.join(parts)} {'is' if len(parts) == 1 else 'are'} not ready yet: waiting for that")
                    told = True
                time.sleep(1)
                continue
        tries -= 1
        time.sleep(0.5)
    why = why or reach.why_not(pctl, ctx, spec)
    return f"status={status}" + (f": {why}" if why else "")


def answers(status: int) -> bool:
    """The app answered through the edge, and not with an error. A redirect that stays one leads to the same address over
    HTTPS, or to a sign-in elsewhere. 401: it asks for a sign-in of its own, some do at every address (HTTP basic auth), and up to 0.26 those could
    not be deployed (R14-273). The edge's own 401, for a private environment, does not carry the release's name."""
    return 200 <= status < 400 or status == 401


def ready(pctl, ctx, spec: dict, host: str, began: float) -> str:
    """Whether a release answers where the proxy will ask it, before any visitor is sent there: "", or what came instead. Docker calls it healthy by then,
    by a health check that may ask for something else, or be content with any answer. Up to 0.26 the visitors were sent to it first and it was asked
    then: those of an app that served well had the errors of a release that was refused, for 11 seconds, and 37 where it hung, at each of its three tries
    (R14-278). "" also when nobody can tell, because the proxy does not run: `proven` asks through the edge afterwards in any case."""
    first = [behind(pctl, ctx, spec, host)]
    if first[0] is None:
        return ""
    return proven(pctl, ctx, spec, lambda: (first.pop() if first else behind(pctl, ctx, spec, host)) or (0, ""), began)


def behind(pctl, ctx, spec: dict, host: str) -> tuple[int, str] | None:
    """(status, release) as `probe` gives it, of the containers of a release that the edge does not know yet: asked for its health_path from where the
    proxy stands, and with several copies the answer of one that does not do well, if there is one. None: nobody can ask."""
    import reach
    pid = reach.stands(pctl, ctx)
    if not pid:
        return None
    ups = reach.at(pctl, ctx, spec)
    if not all(map(pctl.IPV4_DIAL_RE.match, ups)):
        return 502, ""                                          # one has no address: it does not run at this moment
    r = pctl.run(["nsenter", f"--net=/proc/{pid}/ns/net", "--", sys.executable, "-I", "-S", "-c", _BEHIND, os.path.dirname(os.path.abspath(__file__))],
                 check=False, timeout=60, input=json.dumps({"host": host, "path": spec["meta"]["health_path"], "at": ups, "seconds": ASKED_FOR}))
    try:
        got = json.loads(r.stdout) if r.returncode == 0 else None
    except ValueError:
        got = None
    if not got:
        return None
    status = next((s for s in got if not answers(s)), got[0])
    return (502 if status < 0 else status), spec["release"] if status > 0 else ""


ASKED_FOR = 5            # seconds that each of them has to take the connection (as `to_app` tries it), and then for its answer
_BEHIND = "import sys; sys.path.insert(0, sys.argv[1]); import routing; routing.from_there()"


def from_there() -> None:
    """The part of `behind` that runs in the proxy's network, as a program of its own: what each address answered, 0 for no answer in time,
    -1 when it took no connection as long as the proxy would have tried."""
    ask, begun = json.load(sys.stdin), time.monotonic()
    wait = ask["seconds"]
    got = [0] * len(ask["at"])
    headers = {"Host": ask["host"], "X-Forwarded-Host": ask["host"], "X-Forwarded-Proto": "http", "X-Forwarded-For": "127.0.0.1"}      # as from the proxy

    def one(n: int, at: str) -> None:
        while (status := _get(f"http://{at}", ask["host"], ask["path"], headers, wait)[0]) < 0 and time.monotonic() - begun < wait:
            time.sleep(0.25)
        got[n] = status
    each = [threading.Thread(target=one, args=x, daemon=True) for x in enumerate(ask["at"])]
    for t in each:
        t.start()
    for t in each:
        t.join(max(0.0, begun + 5 * wait - time.monotonic()))   # one that is sent from page to page, and each of them is slow
    print(json.dumps(got))


def probe(pctl, ctx, host: str, path: str, timeout: float = 5, gate: str | None = None,
          cookie: str | None = None) -> tuple[int, str]:
    """GET path through the edge as host; (status, X-Paas-Release). A preview's edge answers 401 to anything without
    its pass (render_caddy), so the platform's own checks of a preview carry it, like the browser Bridge opened.
    The release header is read from error answers too: an app whose "/" answers 400 or 404 (a media server, an
    API) is still the release the edge serves, and the boot check counted it as not serving."""
    edge = ctx.p["proxy_url"].rstrip("/")
    headers = {"Host": host}
    if gate:
        headers["Cookie"] = f"{pctl.PREVIEW_COOKIE}={gate}"
    elif cookie:
        headers["Cookie"] = cookie
    status, release = _get(edge, host, path, headers, timeout)
    return max(0, status), release


_META = re.compile(rb"<meta\b[^>]{0,500}>", re.I)


def _sent_on(page: bytes) -> str:
    """Where a page sends a browser by itself, as `<meta http-equiv="refresh" content="1;url=/login">` does."""
    for tag in _META.findall(page):
        if re.search(rb"http-equiv\s*=\s*[\"']?refresh\b", tag, re.I) and (to := re.search(rb"\burl\s*=\s*[\"']?([^\"'>\s]+)", tag, re.I)):
            return html.unescape(to[1].decode("utf-8", "replace"))
    return ""


def _get(at: str, host: str, path: str, headers: dict, timeout: float, on: bool = True) -> tuple[int, str]:
    """(status, X-Paas-Release) of GET path at this address; 0: no answer came; -1: no connection. A page that says 403 and sends every browser on to
    its sign-in is followed there, as a redirect is: that is how Jenkins receives everybody, and it could not be deployed (R14-289)."""
    req = urllib.request.Request(at + path, headers=headers)
    try:
        with urllib.request.build_opener(_StaysHere(at, host), urllib.request.ProxyHandler({})).open(req, timeout=timeout) as r:       # whatever http_proxy says
            return r.status, r.headers.get("X-Paas-Release", "")
    except urllib.error.HTTPError as e:
        with contextlib.closing(e), contextlib.suppress(OSError, ValueError, http.client.HTTPException):         # a page that ends half way, or names no address
            if on and e.code == 403 and (to := _sent_on(e.read(20_000))):
                there = urllib.parse.urlsplit(urllib.parse.urljoin(at + path, to))
                if f"{there.scheme}://{there.netloc}" == at or (there.hostname or "").lower() == host.lower():
                    status, release = _get(at, host, urllib.parse.urlunsplit(("", "", there.path or "/", there.query, "")), headers, timeout, False)
                    if answers(status):
                        return status, release
        return e.code, (e.headers.get("X-Paas-Release", "") if e.headers else "")
    except urllib.error.URLError:
        return -1, ""
    except Exception:
        return 0, ""
