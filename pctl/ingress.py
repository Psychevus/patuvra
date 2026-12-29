"""Direct HTTPS (docs/network.md, "Direct HTTPS"): a TLS front for servers that do not use a Cloudflare Tunnel.

A second copy of the pinned proxy binary runs as a host service (paas-ingress.service), the way the tunnel
connector does: outside Docker, as a throw-away user. It holds ports 80 and 443, terminates TLS and passes
every request to the front door (127.0.0.1:8080), so routing, release switches and probes are the same with
a tunnel, with direct HTTPS, or with both during a move from one to the other. Its configuration is static:

* certificates are obtained on demand, and only for names the front door says it routes (ASK_PATH: exact
  names, never a wildcard). A new app needs no reload here, and nobody can make the server order
  certificates for names it does not serve;
* the visitor's address is the TCP peer. X-Forwarded-* and X-Real-Ip are set from it, and the headers a CDN
  would vouch for (STRIP) are removed, because nothing in front of this listener is trusted;
* the permission endpoint itself is not reachable from outside.

Open ports are a trade: the server's address is public and there is no CDN in front of it.

Bridge is published this way only on request (`pctl ingress --apply --console`), and only at the web sign-in
host (password + one-time code, docs/access.md). Its requests go to the console's own internet-facing listener,
the one the tunnel uses, never through the app proxy; the visitor's address reaches the console in the header
that listener reads, set here from the connection after everything the visitor sent under that name is removed.

Image delivery from CI (docs/autodeploy.md) is published the same way only on request (`--intake`): one path
prefix (/_paas/) of one name, the installation's intake address, goes to the intake's own socket. The intake
accepts nothing without a GitHub identity token for a connected repository, and Bridge does not have to be
published for it.
"""
from __future__ import annotations

import json
import os
import re
import socket
import ssl
import time
import tomllib
from pathlib import Path
from urllib.parse import urlsplit
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees
import ufwrules

FRONT = "127.0.0.1:8080"                      # paas-edge.socket
ASK_PATH = "/__paas/tls-ask"
UNIT = "paas-ingress.service"
UNIT_USER = "paas-ingress"                    # its DynamicUser (User= in the unit): the owner of its sockets
CONF = Path("/etc/paas/ingress/caddy.json")
BIN = Path("/usr/local/lib/paas/caddy")
STORE = "/var/lib/paas-ingress"               # the unit's StateDirectory: certificates and the ACME account key
PORTS = (80, 443)
UFW_COMMENT = "paas direct https"
# Request headers that mean "an intermediary vouches for this" and that apps and the front door act on.
STRIP = ("Cf-*", "True-Client-Ip", "Forwarded", "X-Forwarded-Port", "X-Client-Ip")
NAME_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z")
EMAIL_RE = re.compile(r"^[^@\s\"\\]{1,64}@[A-Za-z0-9.-]{1,253}\Z")
KEYS = ("direct_https", "direct_https_console", "direct_https_intake", "intake_audience", "acme_email", "acme_ca")
CONSOLE_SOCK = "/run/paas-console-public/http.sock"   # paas-console-public.socket: group paas-tunnel may connect
CONSOLE_CLIENT = "Cf-Connecting-Ip"            # where that listener reads the visitor's address (console.py)
INTAKE_SOCK = "/run/paas-intake/http.sock"     # paas-intake.socket: the same group may connect
INTAKE_PATH = "/_paas/*"
DROPIN = Path("/etc/systemd/system/paas-ingress.service.d/console.conf")
DROPIN_TEXT = ("# written by `pctl ingress --apply --console/--intake`: lets the ingress open the internet-facing sockets\n"
               "# of the console and the image intake (it dials only what its configuration names)\n"
               "[Service]\nSupplementaryGroups=paas-tunnel\n")
NOTSENT = Path("/proc/sys/net/ipv4/tcp_notsent_lowat")
IP_RE = re.compile(r"^(\d{1,3}(\.\d{1,3}){3}|[0-9A-Fa-f:]{2,39})\Z")


class IngressError(Exception):
    pass


def bound_queues() -> bool:
    """The unit's root pre-step. Linux lets up to 4 MB wait for each client that reads slowly, and counts them as the ingress's
    memory: a few hundred such clients were enough to have it killed, and every site with it. With this no more than
    64 KB wait that the network has not taken yet; how fast a client that reads is served does not change (Linux's own words:
    Documentation/networking/ip-sysctl). It is the server's setting, so one that the owner has chosen stays."""
    try:
        if safefs.read_text(NOTSENT).strip() not in (str(2**32 - 1), "-1"):        # not Linux's own "no limit"
            return False
        NOTSENT.write_text("65536")
        return True
    except OSError:                                                      # a container's /proc/sys is not to be written
        return False


# ------------------------------------------------------------------------------------------- pure parts
def cert_hosts(hosts) -> list[str]:
    """The names a certificate may be ordered for: exact DNS names that are routed. A wildcard route
    (*.example.com) would let any visitor trigger an order per invented name, so it never qualifies."""
    return sorted({h.lower() for h in hosts or [] if isinstance(h, str) and NAME_RE.match(h.lower())})


def ask_routes(hosts) -> list[dict]:
    """Front-door routes that answer the ingress's question "may I order a certificate for this name?"."""
    names = cert_hosts(hosts)
    yes = [{"match": [{"path": [ASK_PATH], "query": {"domain": names}}],
            "handle": [{"handler": "static_response", "status_code": 200, "body": "routed\n"}],
            "terminal": True}] if names else []          # never an empty value list: nothing would be asked of it
    return yes + [{"match": [{"path": [ASK_PATH]}],
                   "handle": [{"handler": "static_response", "status_code": 403, "body": "not routed\n"}],
                   "terminal": True}]


def issuers(email: str = "", ca: str = "") -> list[dict]:
    if email and not EMAIL_RE.match(email):
        raise IngressError(f"acme_email: {email!r} is not an e-mail address")
    if ca == "internal":                                 # the proxy's own CA: private networks and tests
        return [{"module": "internal"}]
    if ca and not re.match(r"^https://[A-Za-z0-9.-]+(:\d+)?/[\w./-]*\Z", ca):
        raise IngressError(f"acme_ca: {ca!r} is neither an https:// directory URL nor \"internal\"")
    return [{"module": "acme", **({"ca": ca} if ca else {}), **({"email": email} if email else {})}]


def listen(bind, port: int) -> list[str]:
    """Listener addresses: every interface, or only the addresses in platform.direct_https_bind (needed when
    another listener of the platform holds the same port on one interface, as Bridge does for WireGuard devices)."""
    for a in bind or []:
        if not isinstance(a, str) or not IP_RE.match(a):
            raise IngressError(f"direct_https_bind: {a!r} is not an IP address")
    return [f"[{a}]:{port}" if ":" in a else f"{a}:{port}" for a in bind or []] or [f":{port}"]


def render(email: str = "", ca: str = "", bind=None, *, console_host: str | None = None, front: str = FRONT,
           http_port: int = 80, https_port: int = 443, store: str = STORE, console_sock: str = CONSOLE_SOCK,
           intake_host: str | None = None, intake_sock: str = INTAKE_SOCK) -> dict:
    """The ingress's whole configuration. It names no app: it does not change when apps do. The names it may
    carry are the console's web sign-in host, when the owner publishes Bridge here, and the intake's address
    (only its /_paas/ path), when CI delivers images here."""
    for what, name in (("console host", console_host), ("intake host", intake_host)):
        if name is not None and not NAME_RE.match(name):
            raise IngressError(f"{what}: {name!r} is not a DNS name")
    certs = issuers(email, ca)

    def to_socket(sock: str) -> list[dict]:               # two steps: remove first, then set (one handler sets before it deletes)
        return [{"handler": "headers", "request": {"delete": list(STRIP)}},
                {"handler": "headers", "request": {"set": {CONSOLE_CLIENT: ["{http.request.remote.host}"]}}},
                {"handler": "reverse_proxy", "upstreams": [{"dial": f"unix/{sock}"}],
                 "transport": {"protocol": "http", "dial_timeout": "3s"}}]
    to_console = to_socket(console_sock)
    known = list(dict.fromkeys(n for n in (console_host, intake_host) if n))     # ordered at start, not on demand
    to_front = [
        {"handler": "headers", "request": {"delete": list(STRIP),
                                           "set": {"X-Real-Ip": ["{http.request.remote.host}"]}}},
        {"handler": "reverse_proxy", "upstreams": [{"dial": front}],
         # the front door is a systemd socket: it queues while its relay or the proxy restarts
         "load_balancing": {"try_duration": "5s", "try_interval": "250ms"},
         "transport": {"protocol": "http", "dial_timeout": "3s"}},
    ]
    cfg = {
        "admin": {"disabled": True},                     # static configuration: nothing to administer at run time
        "storage": {"module": "file_system", "root": store},
        "logging": {"logs": {"default": {"encoder": {"format": "json"}, "level": "INFO"}}},
        "apps": {
            "tls": {"automation": {
                "on_demand": {"permission": {"module": "http", "endpoint": f"http://{front}{ASK_PATH}"}},
                # the console's name is known here, so its certificate is ordered at start; every other name on demand
                "policies": [*([{"subjects": known, "issuers": certs}] if known else []),
                             {"on_demand": True, "issuers": certs}],
            }},
            "http": {"http_port": http_port, "https_port": https_port, "servers": {
                "https": {
                    "listen": listen(bind, https_port),
                    "protocols": ["h1", "h2"],           # no HTTP/3: no UDP port to open
                    "read_header_timeout": "10s",
                    "idle_timeout": "2m",
                    "tls_connection_policies": [{}],     # TLS for every name; the permission endpoint decides which get a certificate
                    "automatic_https": {"disable_redirects": True},
                    "routes": [
                        {"match": [{"path": [ASK_PATH]}],
                         "handle": [{"handler": "static_response", "status_code": 404, "body": "no route\n"}],
                         "terminal": True},
                        *([{"match": [{"host": [intake_host], "path": [INTAKE_PATH]}], "handle": to_socket(intake_sock),
                            "terminal": True}] if intake_host else []),
                        *([{"match": [{"host": [console_host]}], "handle": to_console, "terminal": True}] if console_host else []),
                        {"handle": to_front},
                    ],
                },
                "http": {                                # ACME HTTP challenges are answered before these routes
                    "listen": listen(bind, http_port),
                    "protocols": ["h1"],
                    "read_header_timeout": "10s",
                    "idle_timeout": "30s",
                    "automatic_https": {"disable": True},
                    "routes": [{"handle": [{"handler": "static_response", "status_code": 308,
                                            "headers": {"Location": ["https://{http.request.host}{http.request.uri}"]}}]}],
                },
            }},
        },
    }
    if ca == "internal":
        cfg["apps"]["pki"] = {"certificate_authorities": {"local": {"install_trust": False}}}
    return cfg


def edit_conf(text: str, on: bool, email: str | None = None, ca: str | None = None,
              console: bool | None = None, intake: bool | None = None, audience: str | None = None) -> tuple[str, list[str]]:
    """platform.toml with direct_https switched (and the ACME settings when given), and what changed. Only these
    keys of [platform] are touched; the result must parse and leave every other setting as it was."""
    try:
        before = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise IngressError(f"platform.toml does not parse: {e}") from e
    want = {"direct_https": on, **({"direct_https_console": console} if console is not None else {}),
            **({"direct_https_intake": intake} if intake is not None else {}),
            **({"intake_audience": audience} if audience is not None else {}),
            **({"acme_email": email} if email is not None else {}), **({"acme_ca": ca} if ca is not None else {})}
    issuers(want.get("acme_email") or "", want.get("acme_ca") or "")     # refuses a bad address or URL
    lines, changed = text.splitlines(), []
    start = next((i for i, l in enumerate(lines) if l.strip() == "[platform]"), None)
    if start is None:
        raise IngressError("platform.toml has no [platform] section")
    for key, value in want.items():
        if (before.get("platform") or {}).get(key, False if isinstance(value, bool) else "") == value:
            continue
        end = next((i for i in range(start + 1, len(lines)) if re.match(r"\s*\[", lines[i])), len(lines))
        while end > start + 1 and not lines[end - 1].strip():
            end -= 1
        lit = ("true" if value else "false") if isinstance(value, bool) else json.dumps(value)
        at = next((i for i in range(start + 1, end) if re.match(rf"\s*{key}\s*=", lines[i])), None)
        if at is None:
            lines.insert(end, f"{key} = {lit}")
        else:
            lines[at] = f"{key} = {lit}"
        changed.append(key)
    out = "\n".join(lines) + "\n"
    after = tomllib.loads(out)
    said = all(after["platform"].get(k) == v for k, v in want.items())
    untouched = all(after.get(s, {}).get(k) == v for s in before for k, v in before[s].items() if (s, k) not in
                    {("platform", k2) for k2 in KEYS})
    if not said or not untouched or set(after) != set(before):
        raise IngressError("platform.toml has a layout this command cannot edit safely: set direct_https "
                           "(and acme_email) in [platform] by hand")
    return (out if changed else text), changed


def ss_argv() -> list[str]:
    """`ss -Htlne`, with -p for root: another user cannot see whose process a socket is (/proc/PID/fd is the owner's)
    and would only be refused it for every process on the host."""
    return ["ss", "-Htlnpe" if os.geteuid() == 0 else "-Htlne"]


def _user_of(uid: str) -> str | None:
    import pwd
    try:
        return pwd.getpwuid(int(uid)).pw_name      # the ingress's DynamicUser too (nss-systemd)
    except (KeyError, ValueError, OverflowError):
        return None


def listeners(ss_out: str, user_of=_user_of) -> list[dict]:
    """Who listens on 80 and 443, from `ss -Htlnpe`: port, address ("*" for every interface), process name and the
    socket's user, for sockets that are not loopback-only. The process shows only to a caller that may look into
    the owner's /proc (root with CAP_SYS_PTRACE); the user comes with the socket itself (-e), so the console broker,
    which is neither, still tells the ingress (user paas-ingress) from something else."""
    out = []
    for line in ss_out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        addr, _, port = parts[3].rpartition(":")
        a = addr.strip("[]").split("%")[0]
        if port.isdigit() and int(port) in PORTS and not (a.startswith("127.") or a == "::1"):
            m = re.search(r'users:\(\("([^"]+)"', line)
            u = re.search(r"\buid:(\d+)", line)
            l = {"port": int(port), "addr": "*" if a in ("0.0.0.0", "*", "::") else a, "proc": m.group(1) if m else "?"}
            if u or re.search(r"\bino:\d+", line):          # -e leaves uid out for root's sockets
                l["user"] = (user_of(u.group(1)) or f"uid {u.group(1)}") if u else "root"
                if l["proc"] == "?":
                    l["proc"] = l["user"]
            out.append(l)
    return out


def in_the_way(found: list[dict], bind, service: str) -> list[dict]:
    """Listeners the ingress cannot share a port with: anything that is not the running ingress itself and
    claims an address the ingress wants (every address, unless direct_https_bind names some)."""
    mine = set(bind or [])
    return [l for l in found if not (service == "active" and (l["proc"] == "caddy" or l.get("user") == UNIT_USER))
            and (not mine or l["addr"] == "*" or l["addr"] in mine)]


def ufw_facts(status: str) -> dict:
    said = ufwrules.read(status)
    return {"active": said["active"], "open": sorted(p for p in PORTS if ufwrules.lets_in(said, "tcp", p, "4"))}


UFW_CACHE = "cache/ufw-facts.json"
UFW_CACHE_AGE = 7200


def firewall(pctl, ctx) -> dict:
    """ufw's view of ports 80 and 443. `ufw status` needs CAP_NET_ADMIN and prints nothing without it (the sandboxed
    console broker): then the facts a root run recorded (this function as root, the hourly audit) stand in, and with
    no recent record the answer is unknown (active None), never "no firewall"."""
    out = pctl.run(ufwrules.ASK, check=False).stdout
    cache = ctx.state / UFW_CACHE
    if out.strip():
        f = ufw_facts(out)
        try:
            cache.parent.mkdir(parents=True, exist_ok=True)
            pctl.write_atomic(cache, json.dumps({**f, "ts": time.time()}))
        except OSError:
            pass
        return f
    try:
        c = safefs.load_json(cache)
        if time.time() - float(c["ts"]) < UFW_CACHE_AGE:
            return {"active": bool(c["active"]), "open": list(c["open"]), "recorded": c["ts"]}
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return {"active": None, "open": []}


# ------------------------------------------------------------------------------------------------- facts
def _reads_signin() -> bool:
    """Root and the console broker read the web sign-in's settings (the broker's own user since A-BROKER-UID step 3b:
    its plan gives it weblogin.json, read only); any other caller sees what the running configuration carries."""
    return os.geteuid() == 0 or os.environ.get("PAAS_SANDBOXED") == "1"


def console_host(p: dict, conf_path: Path = CONF) -> str | None:
    """The name Bridge is published at: the web sign-in host, while the owner asked for it (direct_https_console).
    The sign-in settings are root's and the broker's; another caller sees the name the running configuration already
    carries."""
    if not p.get("direct_https_console"):
        return None
    if _reads_signin():
        import weblogin
        return weblogin.host(weblogin.load())
    try:
        subjects = [s for pol in safefs.load_json(conf_path)["apps"]["tls"]["automation"]["policies"]
                    for s in pol.get("subjects") or []]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return subjects[0] if subjects else None


def intake_host(p: dict, conf_path: Path = CONF) -> str | None:
    """The name CI delivers images to, while the owner asked for it (direct_https_intake): the host of the intake's
    audience (intake_audience, else the web sign-in host, as autodeploy.audience). Another caller than root sees
    the name the running configuration already carries."""
    if not p.get("direct_https_intake"):
        return None
    if p.get("intake_audience"):
        return urlsplit(str(p["intake_audience"])).hostname or None
    if _reads_signin():
        import weblogin
        return weblogin.host(weblogin.load())
    try:
        routes = safefs.load_json(conf_path)["apps"]["http"]["servers"]["https"]["routes"]
        return next(m["host"][0] for r in routes for m in r.get("match") or [] if INTAKE_PATH in (m.get("path") or []))
    except (OSError, ValueError, KeyError, TypeError, IndexError, StopIteration):
        return None


def render_for(pctl, p: dict, conf_path: Path = CONF) -> str:
    return pctl.canonical(render(p.get("acme_email") or "", p.get("acme_ca") or "", p.get("direct_https_bind") or [],
                                 console_host=console_host(p, conf_path), intake_host=intake_host(p, conf_path)))


def routed_hosts(pctl, ctx) -> list[str]:
    """Every public name the front door routes right now."""
    hosts = {str(h) for r in pctl.routes_table(ctx).values() for h in r.get("hosts") or []}
    hosts |= {pr["host"] for pr in pctl.plane_routes(ctx)}
    if (ctx.state / "www" / "index.html").exists():
        hosts.add(f"ops.{ctx.p['domain']}")
    return sorted(hosts)


def facts(pctl, ctx, conf_path: Path = CONF) -> dict:
    p = ctx.p
    want = render_for(pctl, p, conf_path)
    have = safefs.read_text(conf_path) if conf_path.is_file() else None
    hosts = routed_hosts(pctl, ctx)
    names = cert_hosts(hosts)
    unit = lambda u: pctl.run(["systemctl", "is-active", u], check=False).stdout.strip() or "unknown"   # noqa: E731
    return {
        "enabled": bool(p.get("direct_https")),
        "service": unit(UNIT),
        "tunnel": unit("paas-tunnel.service"),
        "config": "missing" if have is None else "current" if have == want else "stale",
        "listeners": listeners(pctl.run(ss_argv(), check=False).stdout),
        "ufw": firewall(pctl, ctx),
        "hosts": names,
        "skipped": sorted(set(hosts) - set(names)),      # wildcard routes: no certificate, they need the tunnel
        "console": console_host(p, conf_path),
        "intake": intake_host(p, conf_path),
        "ca": p.get("acme_ca") or "Let's Encrypt",
        "email": p.get("acme_email") or None,
    }


TRADEOFF = ("Ports 80 and 443 become reachable from the internet and the server's address becomes public; there "
            "is no CDN or DDoS filter in front of it. TLS keys and certificates are kept on this server. "
            "Bridge is not published this way.")


def plan(pctl, ctx, conf_path: Path = CONF) -> dict:
    f = facts(pctl, ctx, conf_path)
    foreign = in_the_way(f["listeners"], ctx.p.get("direct_https_bind"), f["service"])
    steps = [
        {"id": "ports", "title": "Ports 80 and 443 are free for the ingress",
         "done": not foreign, "blocked": bool(foreign),
         "detail": ", ".join(sorted(f"{l['port']} is held by {l['proc']}" + ("" if l["addr"] == "*" else f" on {l['addr']}")
                                    for l in foreign)) or "free",
         **({"hint": "if that is Bridge's listener for WireGuard devices, set direct_https_bind to this server's "
                     "public addresses in platform.toml, so the two do not claim the same address"} if foreign else {})},
        {"id": "conf", "title": "platform.toml says direct_https = true", "done": f["enabled"],
         "detail": "set" if f["enabled"] else "not set"},
        {"id": "firewall", "title": "The firewall lets 80/tcp and 443/tcp in",
         "done": None if f["ufw"]["active"] is None else not f["ufw"]["active"] or f["ufw"]["open"] == list(PORTS),
         "detail": ("not readable here and not recorded in the last two hours (run `sudo pctl ingress`)"
                    if f["ufw"]["active"] is None else
                    f"ufw allows {f['ufw']['open'] or 'neither'}" if f["ufw"]["active"] else
                    "ufw is not active here: open both ports in your provider's firewall as well")},
        {"id": "service", "title": f"{UNIT} runs with the current configuration",
         "done": f["service"] == "active" and f["config"] == "current",
         "detail": f"service {f['service']}, configuration {f['config']}"},
    ]
    return {"schema": "paas.ingress/v1", "facts": f, "steps": steps, "tradeoff": TRADEOFF,
            "ready": all(s["done"] is True for s in steps), "blocked": any(s.get("blocked") for s in steps)}


def answers(bind, seconds: float = 20, port: int = 443) -> bool:
    """Whether the ingress takes connections. systemd calls a plain service active as soon as its process exists: up to 0.25
    a proxy that ended a moment later (a configuration it could not read) was reported as switched on and running."""
    at = str((bind or ["127.0.0.1"])[0])
    until = time.monotonic() + seconds
    while True:
        try:
            with socket.create_connection((at, port), timeout=2):
                return True
        except OSError:
            if time.monotonic() >= until:
                return False
            time.sleep(0.25)


def apply(pctl, ctx, platform_toml: Path, who: str, email: str | None = None, ca: str | None = None,
          console: bool | None = None, conf_path: Path = CONF, dropin: Path = DROPIN,
          intake: bool | None = None, intake_name: str | None = None) -> dict:
    """Switch direct HTTPS on (idempotent). Order matters: the front door learns to answer the permission
    question before the ingress starts asking it. console: publish Bridge at the web sign-in host (True), stop
    publishing it (False), or leave that as it is (None). intake: the same for image delivery from CI, at
    intake_name (which becomes the installation's intake address) or the address it already has."""
    before = plan(pctl, ctx, conf_path)
    audience = None
    if intake_name is not None:
        intake_name = intake_name.strip().lower().rstrip(".")
        if not NAME_RE.match(intake_name):
            raise IngressError(f"--intake-host: {intake_name!r} is not a DNS name")
        audience = f"https://{intake_name}"
    if intake and not (intake_name or intake_host({**ctx.p, "direct_https_intake": True}, conf_path)):
        raise IngressError("CI needs a public name to deliver images to: --intake-host deploy.example.com (a name "
                           "whose A/AAAA record points at this server; it becomes DEPLOY_URL in the workflow)")
    if console:
        import weblogin
        if not weblogin.ready(weblogin.load()):
            raise IngressError("publishing Bridge needs web sign-in first: sudo pctl access web host --host "
                               "bridge.example.com, then sudo pctl access web setup (password and one-time code)")
    if before["blocked"]:
        raise IngressError("; ".join(s["detail"] for s in before["steps"] if s.get("blocked")) +
                           ": the ingress needs both ports. Stop that service, or " + before["steps"][0]["hint"])
    done = []
    text, changed = edit_conf(safefs.read_text(platform_toml), True, email, ca, console, intake, audience)
    if changed:
        pctl.write_atomic(platform_toml, text, mode=platform_toml.stat().st_mode & 0o777)
        ctx.p.update(tomllib.loads(text)["platform"])
        done.append("conf")
    pctl.apply_routes(ctx, pctl.routes_table(ctx))       # the permission routes (render_caddy)
    body = render_for(pctl, ctx.p, conf_path)
    restart = not conf_path.is_file() or safefs.read_text(conf_path) != body
    # the sockets' group only while Bridge or the intake is published
    publish = bool(console_host(ctx.p, conf_path) or intake_host(ctx.p, conf_path))
    if publish != dropin.is_file() or (publish and safefs.read_text(dropin) != DROPIN_TEXT):
        if publish:
            dropin.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            pctl.write_atomic(dropin, DROPIN_TEXT, mode=0o644)
        else:
            dropin.unlink()
        pctl.run(["systemctl", "daemon-reload"])
        done.append("console access")
        restart = True
    if restart:
        conf_path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        pctl.write_atomic(conf_path, body, mode=0o644)
        done.append("config")
    binary = pctl.ingress_binary(ctx)
    pctl.run([binary["binary"], "validate", "--config", str(conf_path)], timeout=60)
    if before["facts"]["ufw"]["active"]:
        for port in PORTS:
            if port not in before["facts"]["ufw"]["open"]:
                pctl.run(["ufw", "allow", f"{port}/tcp", "comment", UFW_COMMENT])
                done.append(f"ufw {port}/tcp")
    pctl.run(["systemctl", "enable", UNIT], check=False)
    if restart or before["facts"]["service"] != "active":
        pctl.run(["systemctl", "restart", UNIT])
        done.append("service")
        if not answers(ctx.p.get("direct_https_bind")):
            log = pctl.run(["journalctl", "-u", UNIT, "-n", "3", "--no-pager", "-o", "cat"], check=False).stdout
            raise IngressError(f"{UNIT} was started and does not take connections on port 443: {pctl.tail_text(log, 300)} "
                               f"(journalctl -u {UNIT})")
    after = plan(pctl, ctx, conf_path)
    ctx.event("ingress.direct", state="on", steps=done, by=who, ready=after["ready"])
    return {**after, "applied": done}


def off(pctl, ctx, platform_toml: Path, who: str) -> dict:
    """Switch direct HTTPS off: stop the listener, close the ports, forget the permission routes. Certificates
    stay in the service's state directory, so switching on again orders nothing new."""
    done = []
    if pctl.run(["systemctl", "is-enabled", UNIT], check=False).stdout.strip() == "enabled" or \
            pctl.run(["systemctl", "is-active", UNIT], check=False).stdout.strip() == "active":
        pctl.run(["systemctl", "disable", "--now", UNIT], check=False)
        done.append("service")
    fw = ufwrules.read(pctl.run(ufwrules.ASK, check=False).stdout)
    for port in PORTS if fw["active"] else ():
        if any((r["to"], r["action"]) == (f"{port}/tcp", "ALLOW") for r in fw["rules"]):       # a list or a profile that a person let in stays
            pctl.run(["ufw", "delete", "allow", f"{port}/tcp"], check=False)
            done.append(f"ufw {port}/tcp")
    text, changed = edit_conf(safefs.read_text(platform_toml), False)
    if changed:
        pctl.write_atomic(platform_toml, text, mode=platform_toml.stat().st_mode & 0o777)
        ctx.p.update(tomllib.loads(text)["platform"])
        done.append("conf")
    pctl.apply_routes(ctx, pctl.routes_table(ctx))
    ctx.event("ingress.direct", state="off", steps=done, by=who)
    return {**plan(pctl, ctx), "applied": done}


# ------------------------------------------------------------------------------------------------- check
def local_addresses(ip_json: str) -> set[str]:
    out = set()
    try:
        for link in json.loads(ip_json or "[]"):
            out |= {a["local"] for a in link.get("addr_info") or [] if a.get("scope") == "global" and a.get("local")}
    except (ValueError, TypeError, AttributeError):
        pass
    return out


def check_host(name: str, mine: set[str], *, port: int = 443, connect: str = "127.0.0.1", timeout: float = 90,
               context: ssl.SSLContext | None = None) -> dict:
    """One name: where its DNS points, and whether this server presents a certificate for it that a browser
    would accept. The first handshake for a name orders its certificate, which takes a few seconds."""
    out = {"host": name, "dns": [], "points_here": None, "tls": False, "detail": ""}
    try:
        out["dns"] = sorted({ai[4][0] for ai in socket.getaddrinfo(name, 443, proto=socket.IPPROTO_TCP)})
        out["points_here"] = bool(set(out["dns"]) & mine) if mine else None
    except OSError as e:
        out["detail"] = f"does not resolve ({e.strerror or e})"
    if context is None:
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2     # Python's default too; stated, not assumed
    ctx = context
    deadline = time.monotonic() + timeout
    while True:
        try:
            with socket.create_connection((connect, port), timeout=10) as raw, \
                    ctx.wrap_socket(raw, server_hostname=name) as tls:
                cert = tls.getpeercert() or {}
                left = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400) if cert.get("notAfter") else None
                issuer = dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "")
                return {**out, "tls": True, "days_left": left, "detail": f"certificate from {issuer or 'its CA'}"
                        + (f", {left} days left" if left is not None else "")}
        except (ssl.SSLError, OSError) as e:
            last = getattr(e, "reason", None) or getattr(e, "strerror", None) or str(e)
            if time.monotonic() >= deadline:
                return {**out, "detail": (out["detail"] + "; " if out["detail"] else "") + f"no valid certificate: {last}"}
            time.sleep(3)


def check(pctl, ctx, timeout: float = 90) -> dict:
    f = facts(pctl, ctx)
    if f["service"] != "active":
        raise IngressError(f"{UNIT} is {f['service']}: switch direct HTTPS on first (pctl ingress --apply)")
    mine = local_addresses(pctl.run(["ip", "-j", "addr"], check=False).stdout)
    trust, own = None, Path(STORE) / "pki" / "authorities" / "local" / "root.crt"
    if f["ca"] == "internal" and own.is_file():       # it signs them itself: that is what must verify here
        trust = ssl.create_default_context(cafile=str(own))
        trust.minimum_version = ssl.TLSVersion.TLSv1_2
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=8) as pool:    # a name that gets no certificate takes the whole timeout: side by side
        rows = list(pool.map(lambda h: check_host(h, mine, timeout=timeout, context=trust), f["hosts"]))
    return {"schema": "paas.ingress.check/v1", "ok": bool(rows) and all(r["tls"] for r in rows), "hosts": rows,
            "skipped": f["skipped"], "addresses": sorted(mine)}


# ------------------------------------------------------------------------------------------------- text
def human(p: dict) -> str:
    if p.get("schema") == "paas.ingress.check/v1":
        lines = [f"{'ok ' if r['tls'] else 'NO '} {r['host']}: {r['detail']}"
                 + ("" if r["points_here"] is not False else
                    f" (DNS points to {', '.join(r['dns'])}, not to this server's {', '.join(p['addresses']) or 'addresses'};"
                    " expected behind NAT, otherwise fix the A/AAAA record)") for r in p["hosts"]]
        lines += [f"--   {h}: wildcard route, no certificate (it needs the tunnel)" for h in p["skipped"]]
        return "\n".join(lines or ["no routed names yet: deploy an app with a host first"])
    f = p["facts"]
    lines = [f"Direct HTTPS: {'on' if f['enabled'] and f['service'] == 'active' else 'off'}"
             f" (certificates: {f['ca']}{', account ' + f['email'] if f['email'] else ''})"]
    lines += [f"  [{'x' if s['done'] else '?' if s['done'] is None else '!' if s.get('blocked') else ' '}] {s['title']}: {s['detail']}" for s in p["steps"]]
    if f["hosts"]:
        lines.append(f"  names that get a certificate: {', '.join(f['hosts'])}")
    if f["skipped"]:
        lines.append(f"  not served directly (wildcard routes): {', '.join(f['skipped'])}")
    if f.get("console"):
        lines.append(f"  Bridge is published at https://{f['console']} (web sign-in: password and one-time code)")
    if f.get("intake"):
        lines.append(f"  CI delivers images to https://{f['intake']}/_paas/v1 (GitHub identity token only; "
                     f"DEPLOY_URL=https://{f['intake']} in the workflow)")
    if f["tunnel"] == "active":
        lines.append("  the tunnel is also active: both paths serve the same apps, which is fine while DNS moves")
    if "applied" in p:
        lines.append("  done now: " + (", ".join(p["applied"]) or "nothing, it was already in place"))
    if not p["ready"]:
        lines += ["", "What it means: " + p["tradeoff"], "Switch it on: sudo pctl ingress --apply [--email you@example.com]"]
    else:
        lines += ["", "Point each name's A/AAAA record at this server, then: sudo pctl ingress --check"]
    return "\n".join(lines)
