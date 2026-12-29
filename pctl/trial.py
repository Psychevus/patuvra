"""A trial: a server that has no domain yet (`install.sh --trial`, docs/install.md, "Try it first").

The name is the server's address as sslip.io writes it: 203.0.113.7 is 203-0-113-7.sslip.io, and that public DNS service
answers every name below it with the address in it. So apps have names, and certificates, before anybody has touched a DNS
zone. Everything else is an ordinary installation with its desired state on this server and direct HTTPS.

What differs is said where it counts, so that a trial does not become production by standing there: the names belong to a
service of somebody else that can stop or be blocked on any day, and everybody's names below it share one site to a
browser. The doctor and the guide name the one step that ends it: `pctl setup --domain example.com`, which changes the
platform's domain and every app's names in one signed commit.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import tempfile
import tomllib
from pathlib import Path

import issues
import safefs

ZONE = "sslip.io"
NAME = re.compile(rf"^(\d{{1,3}})-(\d{{1,3}})-(\d{{1,3}})-(\d{{1,3}})\.{re.escape(ZONE)}\Z")
DOMAIN = re.compile(r"^(?=.{4,253}\Z)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z")
WELCOME = "welcome"


class TrialError(Exception):
    pass


def name_for(address: str) -> str:
    return f"{str(ipaddress.IPv4Address(address)).replace('.', '-')}.{ZONE}"


def address_in(domain) -> str | None:
    """The address a trial's domain names; None for any other domain."""
    m = NAME.match(str(domain or ""))
    try:
        return str(ipaddress.IPv4Address(".".join(m.groups()))) if m else None
    except ValueError:
        return None


# ------------------------------------------------------------------------------------------------- the first app
def page(product: str, console: str) -> str:
    return f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{product} serves this page</title>
<style>:root{{color-scheme:light dark}}body{{font:17px/1.6 system-ui,sans-serif;max-width:40rem;margin:12vh auto;padding:0 1.5rem}}h1{{font-size:1.6rem;line-height:1.25}}
code{{font:.9em ui-monospace,monospace;background:color-mix(in srgb,currentColor 9%,transparent);padding:.15em .4em;border-radius:.3em}}li{{margin:.5em 0}}</style>
<h1>Your server serves this page.</h1>
<p>It is an app like any other here: an image pinned by its digest, described in the state repository, deployed after its health check passed,
and answered over HTTPS. The next one is yours.</p>
<ul><li><code>pctl status</code> shows it, <code>pctl console</code> opens {console}, where you launch your own.</li>
<li><code>pctl guide</code> says what comes next.</li>
<li><code>sudo pctl setup --domain example.com</code> : a domain of its own for this server, and the end of the trial.</li></ul>
</html>
"""


def image(p, ctx, registry: str) -> str:
    """The first app's image, made here from the proxy's own pinned image: nothing but this page is added. Its digest. No build:
    a stopped container takes the files and becomes the image (a build would need a builder and the guard's leave for it)."""
    import recipes
    ref, kid = f"{registry}/catalog/{WELCOME}:{p.VERSION}", ""
    with tempfile.TemporaryDirectory(prefix="paas-welcome-") as tmp:
        put = {"index.html": ("/srv/index.html", page(p.PRODUCT["name"], p.PRODUCT["console"])),
               "Caddyfile": ("/etc/caddy/Caddyfile", recipes.caddyfile(8080, False))}
        try:
            kid = p.run(["docker", "create", "--label", "paas.step=true", "--network", "none", recipes.IMAGES["caddy"]], timeout=900).stdout.strip()
            for name, (dst, text) in put.items():
                f = Path(tmp) / name
                f.write_text(text)
                f.chmod(0o644)                         # the app's user reads it, whatever this process's umask is
                p.run(["docker", "cp", "--quiet", str(f), f"{kid}:{dst}"], timeout=120)
            p.run(["docker", "commit", "--change", f"USER {recipes.UID}", "--change", "ENV XDG_CONFIG_HOME=/tmp XDG_DATA_HOME=/tmp",
                   "--change", 'CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]', kid, ref], timeout=120)
        finally:
            if kid:
                p.run(["docker", "rm", "-f", kid], check=False, timeout=60)
    p.run(["docker", "push", "--quiet", ref], timeout=300)
    got = json.loads(p.run(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", ref]).stdout or "[]")
    digest = next((x.partition("@")[2] for x in got if x.startswith(ref.rpartition(":")[0] + "@")), None)
    if not digest:
        raise TrialError("the first app's image is not in this server's registry: is it running? (sudo pctl setup --apply)")
    return digest


def welcome(p, ctx, who: str) -> dict:
    """The first app: committed, signed and deployed the way every other one is. Again: nothing to do."""
    import appsettings
    import catalog
    host = f"{WELCOME}.{ctx.p['domain']}"
    if (Path(ctx.repo) / "apps" / WELCOME).is_dir():
        return {"app": WELCOME, "host": host, "changed": False}
    e = {"id": WELCOME, "title": "Welcome", "tag": p.VERSION, "user": "10001:10001", "port": 8080, "health_path": "/",
         "health": ["CMD", "wget", "-q", "-T", "3", "-O", "/dev/null", "http://127.0.0.1:8080/"], "volumes": {}, "env": {},
         "tmpfs": ["/tmp:size=16m,uid=10001,gid=10001"], "start_period": "20s", "long_lived": False,
         "origin": "made on this server from the proxy's image (pctl/trial.py)"}
    files = {f"apps/{WELCOME}/compose.yaml":
             catalog.compose(e, WELCOME, f"{catalog.REGISTRY}/catalog/{WELCOME}@{image(p, ctx, catalog.REGISTRY)}", host),
             f"apps/{WELCOME}/paas.toml":
             f'name = "{WELCOME}"\nroute_service = "web"\nport = 8080\nhealth_path = "/"\n\n[defaults]\nmemory = "48m"\n'
             f'cpus = 0.25\n\n[env.production]\nhosts = ["{host}"]\n'}
    sha, unit = appsettings.commit_and_reconcile(p, ctx, files, (f"apps/{WELCOME}/paas.toml", None),
                                                 f"launch {WELCOME}: the first app of this trial (by {who})", "launches its first app", "paas-launch")
    return {"app": WELCOME, "host": host, "changed": True, "commit": sha, "unit": unit}


# ------------------------------------------------------------------------------------------------- the end of the trial
def names(root: Path, domain: str) -> dict[str, list[str]]:
    """Below apps/ in the state repository: each file that has the trial's domain in it, and the names it has there."""
    at, out = re.compile(rf"[a-z0-9.*-]*{re.escape(domain)}", re.I), {}
    for f in sorted((root / "apps").rglob("*")):
        if f.is_file() and not f.is_symlink() and f.suffix != ".age":
            try:
                found = at.findall(safefs.read_text(f))
            except (OSError, UnicodeDecodeError):
                continue
            if found:
                out[str(f.relative_to(root))] = sorted({x.lower() for x in found})
    return out


def edit_conf(text: str, old: str, new: str) -> str:
    """platform.toml with the new domain in it and nothing else changed."""
    out, n = re.subn(rf'(?m)^(\s*domain\s*=\s*)"{re.escape(old)}"', rf'\g<1>"{new}"', text)
    before = tomllib.loads(text)
    before.setdefault("platform", {})["domain"] = new
    if n != 1 or tomllib.loads(out) != before:
        raise TrialError(f'platform.toml has a layout this command cannot edit safely: set domain = "{new}" by hand')
    return out


def points(name: str, address: str, resolve=socket.getaddrinfo) -> str | None:
    """None when the name has this server's address; else what it has."""
    try:
        got = sorted({a[4][0] for a in resolve(name, 443, type=socket.SOCK_STREAM)})
    except OSError:
        return "has no address yet"
    return None if address in got else f"points at {', '.join(got)}"


def plan(p, ctx, domain: str, resolve=socket.getaddrinfo) -> dict:
    old, domain = str(ctx.p.get("domain") or ""), domain.strip().lower().rstrip(".")
    address = address_in(old)
    if not address:
        raise TrialError(f"this server is not on trial: its domain is {old} (domain in /etc/paas/platform.toml)")
    if not DOMAIN.match(domain) or NAME.match(domain):
        raise TrialError(f"{domain!r} is not a domain of your own")
    files = names(Path(ctx.repo), old)
    hosts = sorted({n.lstrip("*.").replace(old, domain) for ns in files.values() for n in ns} - {domain})
    dns = [{"name": h, "problem": points(h, address, resolve)} for h in hosts]
    return {"schema": "paas.trial/v1", "from": old, "to": domain, "address": address, "files": files, "dns": dns,
            "ready": not any(d["problem"] for d in dns)}


def move(p, ctx, conf: Path, domain: str, who: str, anyway: bool = False, resolve=socket.getaddrinfo) -> dict:
    """The platform's domain and every app's names, in one go: a signed commit, then the setting. Without the commit nothing
    has changed."""
    import appsettings
    pl = plan(p, ctx, domain, resolve)
    bad = [f"{d['name']} {d['problem']}" for d in pl["dns"] if d["problem"]]
    if bad and not anyway:
        raise TrialError(f"these names do not lead to this server ({pl['address']}) yet, and an app would not be reached at them: "
                         f"{'; '.join(bad[:5])}. Set an A record for each, or one for *.{pl['to']}, and run this again "
                         "(--yes goes ahead all the same, for a tunnel or a proxy in front of this server)")
    text = safefs.read_text(conf)
    new = edit_conf(text, pl["from"], pl["to"])
    with p.locked(ctx):                                # no reconcile between the two
        if pl["files"]:                                # the commit first: cut off after it, the same command does the rest
            root = Path(ctx.repo)
            now = {f: safefs.read_text(root / f) for f in pl["files"]}
            sha, unit = appsettings.commit_and_reconcile(
                p, ctx, {f: re.sub(re.escape(pl["from"]), pl["to"], t, flags=re.I) for f, t in now.items()},
                [(f, appsettings._sha(t)) for f, t in now.items()], f"{pl['to']} instead of the trial's name (pctl setup --domain by {who})",
                "moves to its own domain", "paas-domain")
            pl.update(commit=sha, unit=unit)
        p.write_atomic(conf, new, 0o600)
    ctx.p["domain"] = pl["to"]
    ctx.event("trial.ended", domain=pl["to"], files=len(pl["files"]), by=who)
    return {**pl, "applied": True}


def human(r: dict) -> str:
    out = [f"{r['from']} (trial) becomes {r['to']}"]
    out += [f"  {'-- ' if d['problem'] else 'ok '} {d['name']}: {d['problem'] or 'leads to this server'}" for d in r["dns"]]
    out += [f"  {f}: {', '.join(n)}" for f, n in r["files"].items()]
    if r.get("applied"):
        out += ["", f"done: commit {r['commit'][:12]}, and the apps are being deployed with their new names (unit {r['unit']})" if r.get("commit")
                else "done: no app had a name of the trial", "next: sudo pctl ingress --check   (orders and verifies each name's certificate)",
                "a sign-in for the web that was set up during the trial needs its new name: sudo pctl access web host --host bridge." + r["to"]]
    else:
        out += ["", "carry it out with: sudo pctl setup --domain " + r["to"] + " --apply" if r["ready"] else
                f"set an A record to {r['address']} for each name marked --, or one for *.{r['to']}, and look again"]
    return "\n".join(out)


def findings(p, ctx) -> list[dict]:
    domain = str(ctx.p.get("domain") or "")
    if not address_in(domain):
        return []
    n = len(p.all_active(ctx))
    return [issues.finding("low", "This server is on trial: its names belong to a public DNS service",
                           [f"domain {domain}: {ZONE} answers every name below it with the address in it; it is run by other people, for free",
                            f"{n} app environment(s) are served at such names. Networks and browsers block them at times, and one "
                            "address change makes them all wrong"],
                           actions=[issues.act("sudo pctl setup --domain example.com", "safe",
                                       "with your own domain: shows what changes and whether its DNS leads here; --apply does it")],
                           subject="trial")]
