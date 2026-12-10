"""Outside-in watch: is each public hostname actually reachable, the way a visitor reaches it?

Born from the first real migration: an app's live site had been down for an unknown time (its host
returned 402 DEPLOYMENT_DISABLED) and its bare domain had no DNS record at all - nothing alerted anyone,
because every check looked from the inside. This checks from the outside, for the platform's own
routes on real domains and for any extra `watch_hosts` (e.g. an app still hosted elsewhere during a
migration): DNS, HTTPS status without following redirects, TLS certificate expiry, known provider
failure signatures and, for dual-stack names, IPv4 and IPv6 separately (a site broken on one family fails
for part of its visitors only) - each explained in plain words. Stdlib only; bounded time per host.
"""
from __future__ import annotations

import datetime as dt
import http.client
import socket
import ssl
import time

PROVIDER_SIGNS = [   # (substring in body or header, explanation)
    ("DEPLOYMENT_DISABLED", "the hosting provider disabled this deployment (Vercel: usually billing or usage limits)"),
    ("DEPLOYMENT_NOT_FOUND", "the hosting provider has no deployment for this hostname"),
    ("DNS_HOSTNAME_RESOLVED_PRIVATE", "the hostname resolves to a private address"),
    ("Error 1033", "Cloudflare Tunnel error: the tunnel for this hostname is not connected"),
    ("Error 1016", "Cloudflare: origin DNS error (the record points nowhere)"),
    ("Error 52", "Cloudflare: the origin did not answer (52x)"),
]


class _Pinned(http.client.HTTPSConnection):
    """HTTPS to one specific address (one address family) with the real hostname for SNI and the
    certificate check: tests the IPv4 and IPv6 paths a visitor might take, separately."""
    def __init__(self, host: str, ip: str, **kw):
        super().__init__(host, 443, **kw)
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, 443), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


UNTESTABLE = (101, 113, 99)   # ENETUNREACH, EHOSTUNREACH, EADDRNOTAVAIL: this host has no route for the family


def per_family(host: str, addrs: list[str], timeout: float = 6.0, path: str = "/") -> dict:
    """{"4": {"ip", "status"|"error", "ms"}, "6": {...}} - one request per family that has a record."""
    out = {}
    for fam in ("4", "6"):
        ip = next((a for a in addrs if (":" in a) == (fam == "6")), None)
        if not ip:
            continue
        t0 = time.monotonic()
        try:
            c = _Pinned(host, ip, timeout=timeout, context=ssl.create_default_context())
            c.request("GET", path, headers={"User-Agent": "paas-watch/1", "Accept": "text/html"})
            r = c.getresponse()
            r.read(1024)
            c.close()
            out[fam] = {"ip": ip, "status": r.status, "ms": round((time.monotonic() - t0) * 1000)}
        except OSError as e:
            if getattr(e, "errno", None) in UNTESTABLE:
                out[fam] = {"ip": ip, "untested": "this host has no route for IPv" + fam}
            else:
                out[fam] = {"ip": ip, "error": type(e).__name__ + (f" ({e.reason})" if isinstance(e, ssl.SSLError) and e.reason else "")}
        except http.client.HTTPException as e:
            out[fam] = {"ip": ip, "error": type(e).__name__}
    return out


def family_problems(host: str, fams: dict) -> list[str]:
    """A site that works over one family and not the other fails for part of its visitors only, which is
    the hardest outage to notice: most mobile networks prefer IPv6, most offices still use IPv4."""
    ok = {f for f, r in fams.items() if "status" in r and r["status"] < 500}
    bad = {f: r for f, r in fams.items() if "error" in r or ("status" in r and r["status"] >= 500)}
    if ok and bad:
        return [f"{host} works over IPv{min(ok)} but not over IPv{f} ({r.get('error') or 'HTTP ' + str(r.get('status'))}): "
                f"visitors whose network prefers IPv{f} cannot reach it" for f, r in bad.items()]
    return []


def check(host: str, timeout: float = 6.0, path: str = "/") -> dict:
    """One host: {"host", "ok", "dns", "status", "ms", "cert_days", "server", "problems": [...]}
    path: what a visitor fetches there (/ for a site; a file for a host that serves only files)."""
    res: dict = {"host": host, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "problems": []}
    if path != "/":
        res["path"] = path
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        res["dns"] = sorted({i[4][0] for i in infos})
    except socket.gaierror as e:
        res.update(ok=False, dns=[])
        res["problems"].append(f"{host} does not resolve ({e.strerror or 'no record'}): visitors get a DNS error")
        return res
    ctx = ssl.create_default_context()
    t0 = time.monotonic()
    try:
        conn = http.client.HTTPSConnection(host, 443, timeout=timeout, context=ctx)
        conn.request("GET", path, headers={"User-Agent": "paas-watch/1", "Accept": "text/html"})
        r = conn.getresponse()
        body = r.read(4096).decode("utf-8", "replace")
        res["ms"] = round((time.monotonic() - t0) * 1000)
        res["status"] = r.status
        res["server"] = r.getheader("server") or ""
        res["location"] = r.getheader("location")
        cert = conn.sock.getpeercert() if conn.sock else None
        conn.close()
        if cert and cert.get("notAfter"):
            exp = dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
            res["cert_days"] = (exp - dt.datetime.now(dt.timezone.utc)).days
            if res["cert_days"] < 14:
                res["problems"].append(f"{host}: TLS certificate expires in {res['cert_days']} days")
        challenge = r.getheader("www-authenticate") or ""
        if r.status == 401 and challenge:          # answers and asks for a login (a demo behind Basic auth): it is up
            res["login"] = challenge.split(" ", 1)[0]
        elif r.status >= 400:
            why = next((w for sign, w in PROVIDER_SIGNS if sign in body or sign in str(r.headers)), None)
            res["problems"].append(f"{host}{path if path != '/' else ''} answers HTTP {r.status}" + (f": {why}" if why else ""))
    except ssl.SSLError as e:
        res["problems"].append(f"{host}: TLS failed ({e.reason or type(e).__name__}): browsers will refuse it")
    except (OSError, http.client.HTTPException) as e:
        res["problems"].append(f"{host}: no HTTPS answer ({type(e).__name__})")
    if len({":" in a for a in res.get("dns", [])}) == 2:        # dual-stack name: test each family on its own
        res["families"] = per_family(host, res["dns"], timeout, path)
        res["problems"] += family_problems(host, res["families"])
    res["ok"] = not res["problems"]
    return res


def login_gate(host: str, timeout: float = 6.0, api: str = "/api/overview") -> dict:
    """Is the console on host behind its sign-in, seen the way a stranger sees it? The sign-in page must load
    (HTTP 200) and the API must refuse a request without a session (HTTP 401). An API that answers anything
    else, or a host that does not answer, fails: the first is an open console, the second a lost way in."""
    res: dict = {"host": host, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "problems": []}
    for path, want, key in (("/", 200, "page"), (api, 401, "api")):
        try:
            conn = http.client.HTTPSConnection(host, 443, timeout=timeout, context=ssl.create_default_context())
            conn.request("GET", path, headers={"User-Agent": "paas-watch/1", "Accept": "text/html" if path == "/" else "application/json"})
            r = conn.getresponse()
            r.read(1024)
            conn.close()
            res[key] = r.status
            if r.status != want:
                res["problems"].append(f"{host}{path} answers HTTP {r.status} without a session (expected {want})")
        except (OSError, http.client.HTTPException) as e:
            res[key] = None
            res["problems"].append(f"{host}{path}: no HTTPS answer ({type(e).__name__})")
    res["ok"] = not res["problems"]
    return res


def check_all(hosts: list[str], timeout: float = 6.0, paths: dict | None = None) -> list[dict]:
    from concurrent.futures import ThreadPoolExecutor
    hosts = sorted({h.strip().lower() for h in hosts if h and "." in h})[:50]
    paths = paths or {}
    with ThreadPoolExecutor(max_workers=8) as ex:
        return list(ex.map(lambda h: check(h, timeout, paths.get(h, "/")), hosts))
