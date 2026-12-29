"""Domain provisioning: plan -> apply -> verify (stdlib only). First adapter: Cloudflare Tunnel + DNS + Access.

Layout for a platform domain D (docs/domains.md):
  bridge.D   -> console's tunnel-only unix socket, Cloudflare Access (+ origin JWT check, + console token);
               127.0.0.1:7070 stays the SSH/loopback path
  status.D, docs.D, D -> Caddy static sites, Access-protected until the owner approves publication
  *.D        -> Caddy (apps and previews only; unknown names get 404 there; admin is never routed here)
  api.D      -> reserved, not routed until an API needs it
Guarantees: only the configured domain's zone is ever touched (the zone name is checked against the
API's answer); existing DNS records the platform did not create are never overwritten (collision);
every write is idempotent and planned first; verification looks from the outside (public DNS, TLS,
Access redirect, wildcard 404). The tunnel token is written root-only and never returned.
"""
from __future__ import annotations

import contextlib
import ipaddress
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

import integrations as ig

TAG = "managed by paas"            # + " instance <id>" in the record comment
PRIVATE = TAG + ": private access"  # the record of `pctl access dns`: a private address, never the tunnel's to take
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
CF_V4 = [ipaddress.ip_network(n) for n in ("173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
                                         "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
                                         "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
                                         "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22")]


class DomainError(Exception):
    pass


CONSOLE_PUBLIC = "unix:/run/paas-console-public/http.sock"   # the console's tunnel-only listener (review BR-07)


def layout(domain: str, console: str = CONSOLE_PUBLIC, proxy: str = "http://127.0.0.1:8080") -> dict:
    if not DOMAIN_RE.match(domain or ""):
        raise DomainError(f"invalid domain {domain!r}")
    return {
        "domain": domain,
        "hosts": [
            {"name": f"bridge.{domain}", "role": "console", "service": console, "access": True},
            {"name": f"status.{domain}", "role": "status", "service": proxy, "access": True},
            {"name": f"docs.{domain}", "role": "docs", "service": proxy, "access": True},
            {"name": f"ops.{domain}", "role": "ops", "service": proxy, "access": True},
            {"name": domain, "role": "site", "service": proxy, "access": True},
            {"name": f"*.{domain}", "role": "apps", "service": proxy, "access": False},
        ],
        "reserved": [f"api.{domain}"],
    }


# ------------------------------------------------------------------------------ Cloudflare
class Cloudflare:
    def __init__(self, cfg: dict):
        self.cfg, self.base = cfg, ig.base_url("cloudflare")
        self.h = {"Authorization": f"Bearer {cfg['api_token']}"}

    def call(self, method: str, path: str, body: dict | None = None) -> dict:
        code, data = ig.jget(method, f"{self.base}{path}", self.h, body)
        if code >= 400 or not data.get("success", code < 300):
            errs = "; ".join(str(e.get("message", e)) for e in (data.get("errors") or [])[:3]) or f"HTTP {code}"
            raise DomainError(f"{method} {path.split('?')[0]}: {errs}")
        return data.get("result")

    def zone(self, domain: str) -> dict:
        zid = self.cfg.get("zone_id")
        if not zid:
            raise DomainError("the Cloudflare integration has no zone ID")
        z = self.call("GET", f"/zones/{zid}")
        if z.get("name") != domain:            # the authorisation is for this domain only
            raise DomainError(f"zone {zid} is {z.get('name')!r}, not {domain!r}: refusing")
        return z


def _merge(mine: list[dict], there: list[dict], former: str = "") -> tuple[list[dict], list[dict]]:
    """(the whole ingress, the rules of others in it). Cloudflare takes a tunnel's rules as one list, so what somebody else
    added (the remote MCP address, a hostname from the dashboard) is written back with ours, in its order. The first rule
    that fits answers: theirs go before our wildcard, and one that would take a name of ours goes after our names."""
    names = {r["hostname"] for r in mine} | ({h["name"] for h in layout(former)["hosts"]} if former else set())
    theirs = [r for r in there if (r.get("hostname") or r.get("path")) and (r.get("path") or r.get("hostname") not in names)]
    broad = [r for r in theirs if not r.get("path") and any(_takes(r, x["hostname"]) for x in mine)]
    return [r for r in theirs if r not in broad] + mine + broad + [{"service": "http_status:404"}], theirs


def plan(cfg: dict, domain: str, emails: list[str], instance_id: str, instance_name: str = "", former: str = "") -> dict:
    """Read-only: what apply() would create or change, with collisions. Never writes. `former`: the platform's domain until
    now, whose names leave the tunnel when it is another one."""
    cf, lay = Cloudflare(cfg), layout(domain)
    z = cf.zone(domain)
    acct = cfg["account_id"]
    name = f"paas-{re.sub(r'[^a-z0-9-]', '-', instance_id.lower())[:40]}"
    tunnels = cf.call("GET", f"/accounts/{acct}/cfd_tunnel?name={name}&is_deleted=false") or []
    tunnel = tunnels[0] if tunnels else None
    records = cf.call("GET", f"/zones/{z['id']}/dns_records?per_page=500") or []
    target = f"{tunnel['id']}.cfargotunnel.com" if tunnel else "<new tunnel>.cfargotunnel.com"
    dns, collisions = [], []
    for hst in lay["hosts"]:
        existing = [r for r in records if r.get("name") == hst["name"]]
        mine = [r for r in existing if TAG in (r.get("comment") or "") and PRIVATE not in r["comment"]]
        if existing and not mine:
            private = PRIVATE in (existing[0].get("comment") or "")
            collisions.append({"name": hst["name"], "type": existing[0].get("type"), "content": existing[0].get("content"),
                               "why": "the address of private access (pctl access dns): delete the record in Cloudflare if Bridge "
                                      "is to be reached through the tunnel instead" if private else
                                      "a record this platform did not create: left untouched"})
            continue
        if mine and mine[0].get("content") == target and mine[0].get("proxied"):
            dns.append({"name": hst["name"], "action": "keep"})
        else:
            dns.append({"name": hst["name"], "action": "update" if mine else "create", "type": "CNAME", "content": target, "proxied": True})
    apps = cf.call("GET", f"/accounts/{acct}/access/apps?per_page=100") or []
    access = []
    for hst in lay["hosts"]:
        if hst["access"]:
            have = [a for a in apps if a.get("domain") == hst["name"]]
            access.append({"name": hst["name"], "action": "keep" if have else "create"})
    emails = sorted({e.strip().lower() for e in emails if re.fullmatch(r"[^@\s]{1,64}@[a-z0-9.-]{1,253}", e.strip().lower())})
    if not emails:
        raise DomainError("at least one login email is required for Cloudflare Access")
    there = (cf.call("GET", f"/accounts/{acct}/cfd_tunnel/{tunnel['id']}/configurations") or {}).get("config") if tunnel else None
    kept = _merge([{"hostname": h["name"], "service": h["service"]} for h in lay["hosts"]], (there or {}).get("ingress") or [], former)[1]
    return {"domain": domain, "former": former if former != domain else "", "zone": {"id": z["id"], "status": z.get("status"), "name_servers": z.get("name_servers", [])},
            "tunnel": {"name": name, "id": tunnel["id"] if tunnel else None, "action": "keep" if tunnel else "create"},
            "ingress": [{"hostname": h["name"], "service": h["service"], "access": h["access"]} for h in lay["hosts"]],
            "kept": [{k: r[k] for k in ("hostname", "path", "service") if r.get(k)} for r in kept],
            "dns": dns, "collisions": collisions, "access": access, "emails": emails, "reserved": lay["reserved"],
            "cost": "Cloudflare Tunnel, DNS and Access (Zero Trust Free, up to 50 users): no charge",
            "instance": {"id": instance_id, "name": instance_name or instance_id},
            "ready": z.get("status") == "active"}


def apply(cfg: dict, pl: dict, team: str, token_path) -> dict:
    """Idempotent: tunnel, its token (root-only file), ingress, DNS records tagged as ours, one Access
    policy for the emails and one self-hosted Access app per protected host. Returns the Access aud tag
    for bridge (the console verifies it) and what was done."""
    if not pl.get("ready"):
        raise DomainError(f"zone {pl['domain']} is not active yet (status {pl['zone']['status']}): change the "
                          f"nameservers at the registrar to {', '.join(pl['zone']['name_servers']) or 'the Cloudflare ones'}")
    if pl["collisions"]:
        raise DomainError("existing DNS records collide: " + ", ".join(c["name"] for c in pl["collisions"]))
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}\.cloudflareaccess\.com", team or ""):
        raise DomainError("Zero Trust team domain missing (team.cloudflareaccess.com)")
    cf, acct, done = Cloudflare(cfg), cfg["account_id"], []
    tid = pl["tunnel"]["id"]
    if not tid:
        t = cf.call("POST", f"/accounts/{acct}/cfd_tunnel", {"name": pl["tunnel"]["name"], "config_src": "cloudflare"})
        tid = t["id"]; done.append(f"tunnel {pl['tunnel']['name']} created")
    tok = cf.call("GET", f"/accounts/{acct}/cfd_tunnel/{tid}/token")
    fresh = _write_secret(token_path, tok)              # root-only; never returned or logged
    # Access first, so the tunnel never routes a protected host without its policy
    pol_name = f"{pl['instance']['name']} owners ({pl['domain']})"
    pols = cf.call("GET", f"/accounts/{acct}/access/policies?per_page=100") or []
    # by its end when the instance was renamed since: the Access apps hold the policy they were made with, not a new one
    pol = next((p for p in pols if p.get("name") == pol_name),
               next((p for p in pols if str(p.get("name")).endswith(f" owners ({pl['domain']})")), None))
    body = {"name": pol_name, "decision": "allow", "include": [{"email": {"email": e}} for e in pl["emails"]], "session_duration": "24h"}
    if not pol or any(pol.get(k) != body[k] for k in body):
        pol = cf.call("PUT", f"/accounts/{acct}/access/policies/{pol['id']}", body) if pol else cf.call("POST", f"/accounts/{acct}/access/policies", body)
        done.append("Access policy for " + ", ".join(pl["emails"]))
    apps = cf.call("GET", f"/accounts/{acct}/access/apps?per_page=100") or []
    auds = {}
    for a in pl["access"]:
        have = next((x for x in apps if x.get("domain") == a["name"]), None)
        if not have:
            short = a["name"].startswith(("bridge.", "ops."))
            have = cf.call("POST", f"/accounts/{acct}/access/apps", {"type": "self_hosted", "name": f"{pl['instance']['name']} {a['name']}",
                                                                      "domain": a["name"], "policies": [pol["id"]],
                                                                      "session_duration": "4h" if short else "24h",
                                                                      "app_launcher_visible": False, "http_only_cookie_attribute": True,
                                                                      "enable_binding_cookie": short})
            done.append(f"Access app {a['name']}")
        auds[a["name"]] = have.get("aud")
    ingress = []
    for h in pl["ingress"]:
        rule = {"hostname": h["hostname"], "service": h["service"]}
        if h["access"] and auds.get(h["hostname"]):
            rule["originRequest"] = {"access": {"required": True, "teamName": team.split(".")[0], "audTag": [auds[h["hostname"]]]}}
        ingress.append(rule)
    was = (cf.call("GET", f"/accounts/{acct}/cfd_tunnel/{tid}/configurations") or {}).get("config") or {}
    rules, kept = _merge(ingress, was.get("ingress") or [], pl.get("former") or "")
    if rules != was.get("ingress"):
        cf.call("PUT", f"/accounts/{acct}/cfd_tunnel/{tid}/configurations", {"config": {**was, "ingress": rules}})
        done.append(f"tunnel ingress: {len(ingress)} hostnames"
                    + (f", and {len(kept)} that were there: {', '.join(r.get('hostname') or r['path'] for r in kept[:8])}" if kept else ""))
    zid = pl["zone"]["id"]
    records = cf.call("GET", f"/zones/{zid}/dns_records?per_page=500") or []
    for d in pl["dns"]:
        body = {"type": "CNAME", "name": d["name"], "content": f"{tid}.cfargotunnel.com", "proxied": True,
                "comment": f"{TAG} instance {pl['instance']['id']}"}
        mine = next((r for r in records if r.get("name") == d["name"] and TAG in (r.get("comment") or "")
                     and PRIVATE not in r["comment"]), None)
        if mine and mine.get("content") == body["content"]:
            continue
        if mine:
            cf.call("PUT", f"/zones/{zid}/dns_records/{mine['id']}", body)
        else:
            cf.call("POST", f"/zones/{zid}/dns_records", body)
        done.append(f"DNS {d['name']}")
    return {"tunnel_id": tid, "new_token": fresh, "bridge_aud": auds.get(f"bridge.{pl['domain']}"), "auds": auds, "done": done}


def _write_secret(path, value: str) -> bool:
    """True: it is another one than before. The tunnel's token, in a directory the console broker writes (/etc/paas/keys/tunnel): by safefs, not by name
    (up to 0.23 root wrote token.tmp by name, through any link the broker left there: R11-4)."""
    from pathlib import Path
    import safefs
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError, ValueError):
        if safefs.read_text(p) == value:
            return False                                # a connector that runs with it keeps its connections
    safefs.write_atomic(p, value, {p.parent}, mode=0o400)
    return True


# ------------------------------------------------------------------------- one more host
def tunnel_of_token(token: str) -> tuple[str, str]:
    """(account tag, tunnel id) from a connector token (base64 JSON {"a", "t", "s"}); the secret part is dropped."""
    import base64
    t = (token or "").strip()
    try:
        d = json.loads(base64.b64decode(t + "=" * (-len(t) % 4), validate=False))
    except (ValueError, TypeError):
        d = None
    if not (isinstance(d, dict) and isinstance(d.get("a"), str) and isinstance(d.get("t"), str) and d["a"] and d["t"]):
        raise DomainError("the tunnel token does not name its account and tunnel")
    return d["a"], d["t"]


def _takes(rule: dict, host: str) -> bool:
    """Would this ingress rule answer for host (it is the catch-all, the same name, or a wildcard over it)?"""
    h = rule.get("hostname")
    return not h or h == host or (h.startswith("*.") and host.endswith(h[1:]))


def route_host(cfg: dict, tunnel_id: str, host: str, service: str, remove: bool = False) -> dict:
    """Add (or remove) one public hostname in a remotely managed tunnel, keeping every other rule and setting.
    The new rule goes before the first rule that would otherwise answer for the name; a name already routed
    somewhere else is left untouched (refused). DNS: an exact record must point at this tunnel; without one, a
    wildcard over the name that points at this tunnel is enough, otherwise a proxied CNAME tagged as ours is
    created (only inside the integration's own zone). Everything is read and checked before the first write."""
    if not DOMAIN_RE.match(host or ""):
        raise DomainError(f"invalid host name {host!r}")
    cf, acct, done = Cloudflare(cfg), cfg["account_id"], []
    cur = cf.call("GET", f"/accounts/{acct}/cfd_tunnel/{tunnel_id}/configurations") or {}
    conf = dict(cur.get("config") or {})
    ingress = [dict(r) for r in (conf.get("ingress") or [])]
    if not ingress or ingress[-1].get("hostname"):
        raise DomainError("the tunnel's ingress has no catch-all rule at the end: left untouched")
    mine = [r for r in ingress if r.get("hostname") == host and not r.get("path")]
    dns, create = None, None
    if not remove:
        if mine and not all(r.get("service") == service for r in mine):
            raise DomainError(f"{host} is already routed to {mine[0].get('service')}: left untouched")
        zid = cfg.get("zone_id")
        zone = (cf.call("GET", f"/zones/{zid}") or {}).get("name", "") if zid else ""
        target = f"{tunnel_id}.cfargotunnel.com"
        if not zone or not host.endswith("." + zone):
            dns = f"{host} is outside the connected zone: point it at {target} yourself"
        else:
            records = cf.call("GET", f"/zones/{zid}/dns_records?per_page=500") or []
            exact = [r for r in records if r.get("name") == host]
            wild = [r for r in records if r.get("name") == "*." + host.split(".", 1)[1]]
            if exact and not any(r.get("content") == target for r in exact):
                raise DomainError(f"DNS {host} points elsewhere ({exact[0].get('type')} {exact[0].get('content')}): left untouched")
            if exact:
                dns = f"DNS {host} kept"
            elif any(r.get("content") == target for r in wild):
                dns = f"DNS {host} covered by {wild[0]['name']}"
            else:
                create = {"type": "CNAME", "name": host, "content": target, "proxied": True, "comment": f"{TAG} remote MCP"}
    if remove:
        mine = [r for r in mine if r.get("service") == service]          # the name may serve something else by now
    if remove and mine:
        conf["ingress"] = [r for r in ingress if r not in mine]
        done.append(f"tunnel route {host} removed")
    elif not remove and not mine:
        at = next(i for i, r in enumerate(ingress) if _takes(r, host))
        conf["ingress"] = ingress[:at] + [{"hostname": host, "service": service}] + ingress[at:]
        done.append(f"tunnel route {host} -> {service}")
    elif not remove:
        done.append(f"tunnel route {host} kept")
    if "ingress" in conf and conf["ingress"] != ingress:
        cf.call("PUT", f"/accounts/{acct}/cfd_tunnel/{tunnel_id}/configurations", {"config": conf})
    if create:
        cf.call("POST", f"/zones/{cfg['zone_id']}/dns_records", create)
        done.append(f"DNS {host} -> tunnel")
    elif dns and dns.startswith("DNS "):
        done.append(dns)
    return {"done": done, **({"dns": dns} if dns and not dns.startswith("DNS ") else {})}


# ------------------------------------------------------------------------------- verify
def _resolve(name: str) -> list[str]:
    try:
        return sorted({i[4][0] for i in socket.getaddrinfo(name, 443, proto=socket.IPPROTO_TCP)})
    except socket.gaierror:
        return []


def _get(url: str) -> tuple[int, str, str]:
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    op = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:
        with op.open(urllib.request.Request(url, headers={"User-Agent": "paas-verify"}), timeout=10) as r:
            return r.status, r.headers.get("Location", ""), ""
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Location", ""), ""
    except (urllib.error.URLError, OSError) as e:
        return 0, "", f"{type(e).__name__}: {getattr(e, 'reason', e)}"


def access_login(loc: str) -> bool:
    """A redirect to Cloudflare Access's login: https, to a host under cloudflareaccess.com. Judged by the
    redirect's host, never by its text: a path, a query or a look-alike host that only contains the name is not."""
    try:
        u = urllib.parse.urlsplit(loc)
        host = (u.hostname or "").rstrip(".").lower()
    except ValueError:
        return False
    return u.scheme == "https" and host.endswith(".cloudflareaccess.com")


def verify(domain: str, resolve=_resolve, get=_get) -> dict:
    """From the outside: names resolve to Cloudflare, TLS is valid, protected hosts redirect to Access,
    a random app name reaches Caddy and gets 404 (wildcard works, nothing leaks)."""
    lay, checks = layout(domain), []
    for h in lay["hosts"]:
        name = h["name"].replace("*", f"paas-probe-{int(time.time()) % 100000}")
        ips = resolve(name)
        cf = bool(ips) and all(any(ipaddress.ip_address(i) in n for n in CF_V4) for i in ips if ":" not in i)
        code, loc, err = get(f"https://{name}/") if ips else (0, "", "does not resolve")
        if h["access"]:
            ok = cf and code in (302, 303) and access_login(loc)
            want = "redirect to Cloudflare Access login"
        else:
            ok = cf and code == 404
            want = "404 from the platform proxy (unknown app)"
        checks.append({"host": name, "ok": ok, "resolves_to_cloudflare": cf, "status": code, "error": err or None, "want": want,
                       "seen": f"HTTP {code}" + (f" -> {loc.split('?')[0]}" if loc else "") if code else err})
    return {"domain": domain, "ok": all(c["ok"] for c in checks), "checks": checks, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
