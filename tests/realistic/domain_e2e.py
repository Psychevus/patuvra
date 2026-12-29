#!/usr/bin/env python3
"""The platform's domain on an installed server, with a stand-in for Cloudflare's API and the real connector (R14-120, R14-121).

    sudo python3 tests/realistic/domain_e2e.py

The stand-in keeps what the real one keeps and does what matters here: a tunnel's rules are written as one list, a second
record of a name is refused. The connector is the pinned cloudflared under its own unit; it is given an address that nobody
answers (203.0.113.0/24), so nothing of this leaves the server. Refuses to run where a domain or Cloudflare is set up already.

  connected   a token that is not active is not kept; one that is, is, and is never printed
  planned     the plan names everything and writes nothing; another zone is refused
  half        a write that Cloudflare refuses half-way is said, and the same command goes on from there
  applied     names, rules, logins and records are there, the token is root's, and the answer says that nothing connects yet
  again       the same command once more changes nothing, at Cloudflare and here
  kept        one more login e-mail leaves the remote MCP address and the owner's own hostname in the tunnel; who loses the
              login is named
  private     the address of private access is not taken over
  shut        the connector runs without a connection: told after three looks, a critical finding, and not called "active"
  dies        a connector that ends at once, and is started again and again, is the same; what it says itself is in the finding
  back        once it has connections the finding is gone and the owner is told
  off         a connector that is switched off on purpose is nobody's news

One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import compose_import_e2e as ci  # noqa: E402
import doors  # noqa: E402
import pctl  # noqa: E402

CHECKS = 11
DOMAIN, TOKEN, ZONE, ACCOUNT = "domain-e2e.test", "cf-e2e-token-0123456789abcdef", "f" * 32, "e" * 32
UNIT = "paas-tunnel.service"
DROPIN = Path(f"/etc/systemd/system/{UNIT}.d/zz-domain-e2e.conf")
check = ci.check


class Cloudflare(BaseHTTPRequestHandler):
    """Its state is the class's; `refuse` names the kind of write that is refused."""
    zone = {"id": ZONE, "name": DOMAIN, "status": "active", "name_servers": ["ana.ns.cloudflare.com"]}
    kept: dict[str, list] = {"cfd_tunnel": [], "dns_records": [], "policies": [], "apps": []}
    config: dict = {}
    writes: list[str] = []
    refuse, n = "", 0

    def log_message(self, *a) -> None:
        pass

    def reply(self, result, code: int = 200, why: str = "") -> None:
        raw = json.dumps({"success": code < 400, "result": result, "errors": [{"code": 1, "message": why}] if why else []}).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def collection(self, kind: str, body: dict, q: dict) -> None:
        there = self.kept[kind]
        if self.command == "GET":
            return self.reply([r for r in there if "name" not in q or r.get("name") == q["name"][0]])
        if kind == "dns_records" and any(r["name"] == body["name"] for r in there):
            return self.reply(None, 400, "An A, AAAA, or CNAME record with that host already exists.")
        Cloudflare.n += 1
        there.append({"id": f"00000000-0000-4000-8000-{Cloudflare.n:012d}", **({"aud": f"{Cloudflare.n:064x}"} if kind == "apps" else {}), **body})
        return self.reply(there[-1])

    def answer(self) -> None:
        u, size = urlsplit(self.path), int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(size)) if size else {}
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            return self.reply(None, 403, "Authentication error")
        path = u.path.strip("/").split("/")
        if self.command != "GET":
            if self.refuse and self.refuse in path:
                return self.reply(None, 403, "Authentication error")
            self.writes.append(f"{self.command} {path[-1] if path[-1] in self.kept else path[-2]}")
        if path[-1] == "verify":
            return self.reply({"status": "active"})
        if path == ["zones", ZONE]:
            return self.reply(self.zone)
        if path[-1] == "token":
            return self.reply(base64.b64encode(json.dumps({"a": ACCOUNT, "t": path[-2], "s": base64.b64encode(b"s" * 32).decode()}).encode()).decode())
        if path[-1] == "configurations":
            if self.command == "PUT":
                Cloudflare.config = body["config"]
            return self.reply({"config": self.config})
        if path[-1] in self.kept:
            return self.collection(path[-1], body, parse_qs(u.query))
        row = next((r for r in self.kept.get(path[-2], []) if r["id"] == path[-1]), None)
        if row is None:
            return self.reply(None, 404, "not found")
        row.update(body)
        return self.reply(row)

    do_GET = do_POST = do_PUT = answer


def ctl(*args: str, stdin: str | None = None) -> tuple[int, dict, str]:
    """(exit code, its answer, everything it printed)."""
    r = subprocess.run(["pctl", "--json", *args], capture_output=True, text=True, timeout=180, input=stdin)
    try:
        got = json.loads(r.stdout)
    except ValueError:
        got = {}
    return r.returncode, got if isinstance(got, dict) else {"rows": got}, r.stdout + r.stderr


def routed() -> list[str]:
    return [r.get("hostname") or "" for r in Cloudflare.config.get("ingress") or []]


def writes() -> list[str]:
    got, Cloudflare.writes = Cloudflare.writes, []
    return got


def dropin(text: str) -> None:
    DROPIN.parent.mkdir(parents=True, exist_ok=True)
    DROPIN.write_text(f"[Service]\n{text}\n")
    subprocess.run(["systemctl", "daemon-reload"], check=True)


def passes(ctx, n: int = 3) -> tuple[list[str], list[dict]]:
    """n looks of the watchdog: (the door's events meanwhile, the doctor's findings of the doors after them)."""
    before = len(pctl.read_events(ctx, 100_000))
    for _ in range(n):
        ctl("watchdog")
    told = [e["event"] for e in pctl.read_events(ctx, 100_000)[before:] if str(e.get("event")).startswith("door.")]
    found = [f for f in ctl("doctor")[1].get("rows") or [] if "public addresses are down" in f["title"]]
    return told, found


def cloudflare_side(ctx) -> None:
    keys = {"account_id": ACCOUNT, "zone_id": ZONE, "team_domain": "team.cloudflareaccess.com"}
    bad = ctl("integrations", "connect", "cloudflare", stdin=json.dumps({**keys, "api_token": "not-the-token-0123456789"}))
    good = ctl("integrations", "connect", "cloudflare", stdin=json.dumps({**keys, "api_token": TOKEN}))
    check("connected", bad[1].get("saved") is False and good[1].get("saved") is True and TOKEN not in bad[2] + good[2], refused=bad[1].get("error"))

    writes()
    plan, other = ctl("domain", "plan", DOMAIN, "--email", "ada@example.com"), ctl("domain", "plan", "other.test", "--email", "ada@example.com")
    check("planned", plan[0] == 0 and len(plan[1]["dns"]) == 6 and not plan[1]["collisions"] and plan[1]["ready"] and writes() == [] and other[0] == 1
          and "refusing" in other[2], other=other[2][-200:])

    Cloudflare.refuse = "dns_records"
    cut = ctl("domain", "apply", DOMAIN, "--email", "ada@example.com")
    Cloudflare.refuse = ""
    first = writes()
    dropin("Environment=TUNNEL_EDGE=203.0.113.9:7844")
    rc, got, said = ctl("domain", "apply", DOMAIN, "--email", "ada@example.com")
    then = writes()
    check("half", cut[0] == 1 and "dns_records" in cut[2] and "Authentication error" in cut[2] and first.count("POST cfd_tunnel") == 1 and rc == 0
          and "POST cfd_tunnel" not in then and "POST apps" not in then and then.count("POST dns_records") == 6, said=cut[2][-200:], then=then)

    rules = {r.get("hostname"): r for r in Cloudflare.config["ingress"]}
    locked = [f"{x}{DOMAIN}" for x in ("bridge.", "status.", "docs.", "ops.", "")]
    token = pctl.TUNNEL_TOKEN.stat()
    check("applied", all(rules[h]["originRequest"]["access"]["required"] for h in locked) and rules[None]["service"] == "http_status:404"
          and Cloudflare.kept["policies"][0]["include"] == [{"email": {"email": "ada@example.com"}}] and (token.st_uid, token.st_mode & 0o007) == (0, 0)
          and pctl.TUNNEL_TOKEN.read_text() not in said and "without a connection" in got["tunnel"] and "journalctl" in got["next"], tunnel=got.get("tunnel"))

    same = ctl("domain", "apply")
    check("again", same[0] == 0 and same[1]["done"] == ["nothing to change"] and writes() == [], done=same[1].get("done"))


def others(ctx) -> None:
    Cloudflare.config["ingress"].insert(0, {"hostname": "nas.example.net", "service": "http://127.0.0.1:81"})
    mcp = ctl("mcp", "remote", "on", "--host", f"mcp.{DOMAIN}", "--bridge", f"https://bridge.{DOMAIN}")
    plan = ctl("domain", "plan", "--email", "bob@example.com")[1]
    got = ctl("domain", "apply", "--email", "bob@example.com")
    hosts = routed()
    off = ctl("mcp", "remote", "off")
    check("kept", mcp[0] == 0 and plan["loses_sign_in"] == ["ada@example.com"] and got[1]["no_longer_signs_in"] == ["ada@example.com"]
          and {f"mcp.{DOMAIN}", "nas.example.net"} <= set(hosts) and hosts.index(f"mcp.{DOMAIN}") < hosts.index(f"*.{DOMAIN}") and hosts[-1] == ""
          and off[0] == 0 and f"mcp.{DOMAIN}" not in routed() and "nas.example.net" in routed(), hosts=hosts, then=routed(),
          loses=plan.get("loses_sign_in"), rc=(mcp[0], got[0], off[0]), said=(mcp[2] + off[2])[-300:])

    rec = next(r for r in Cloudflare.kept["dns_records"] if r["name"] == f"bridge.{DOMAIN}")
    was = dict(rec)
    rec.update(type="A", content="10.77.0.1", proxied=False, comment="managed by paas: private access")
    writes()
    got = ctl("domain", "apply")
    check("private", got[0] == 1 and "collide" in got[2] and rec["content"] == "10.77.0.1" and writes() == [], said=got[2][-200:])
    rec.update(was)


def connector(ctx) -> None:
    told, found = passes(ctx)
    word = ctl("domain", "status")[1]["tunnel_service"]
    more = passes(ctx, 2)[0]
    check("shut", told == ["door.closed"] and more == [] and len(found) == 1 and found[0]["severity"] == "critical" and "without a connection" in word,
          told=told, found=found, word=word)

    # it ends after its first line, as one does whose tunnel was deleted
    dropin("ExecStart=\nExecStart=/usr/local/lib/paas/cloudflared tunnel --no-autoupdate --metrics 127.0.0.1:20241 run --token no-token-at-all")
    subprocess.run(["systemctl", "restart", UNIT], check=False)
    time.sleep(8)
    passes(ctx, 1)
    found = passes(ctx, 1)[1]
    check("dies", len(found) == 1 and any("token is not valid" in x for x in found[0]["observations"])
          and any(a["command"] == "pctl domain apply" for a in found[0]["actions"]), found=found)

    stub = ("import http.server as h, json\nclass R(h.BaseHTTPRequestHandler):\n def do_GET(s):\n  b = json.dumps({'status': 200, 'readyConnections': 4}).encode()\n"
            "  s.send_response(200); s.send_header('Content-Length', str(len(b))); s.end_headers(); s.wfile.write(b)\nh.HTTPServer(('127.0.0.1', 20241), R).serve_forever()\n")
    dropin(f"ExecStart=\nExecStart=/usr/bin/python3 -c \"import base64; exec(base64.b64decode('{base64.b64encode(stub.encode()).decode()}'))\"")
    subprocess.run(["systemctl", "restart", UNIT], check=False)
    time.sleep(3)
    told, found = passes(ctx, 2)                            # two: systemd may have started the broken one once more since the last look
    word = ctl("domain", "status")[1]["tunnel_service"]
    check("back", told == ["door.open"] and found == [] and word == "active, 4 connections to Cloudflare", told=told, word=word, found=found)

    subprocess.run(["systemctl", "disable", "--now", UNIT], capture_output=True, check=False)
    told, found = passes(ctx)
    check("off", told == [] and found == [], told=told, found=found)


def remote(ctx) -> Path:
    import mcpremote
    return mcpremote._dir(ctx) / "remote.json"


def away(ctx, mcp: str | None) -> None:
    subprocess.run(["systemctl", "disable", "--now", UNIT], capture_output=True, check=False)
    DROPIN.unlink(missing_ok=True)
    if DROPIN.parent.is_dir() and not any(DROPIN.parent.iterdir()):
        DROPIN.parent.rmdir()
    subprocess.run(["systemctl", "daemon-reload"], check=False)
    for f in (pctl.TUNNEL_TOKEN, ctx.state / pctl.EDGE_STATE, ctx.state / doors.STATE):
        f.unlink(missing_ok=True)
    ctl("integrations", "disconnect", "cloudflare")
    if mcp is None:
        remote(ctx).unlink(missing_ok=True)
    else:
        pctl.write_atomic(remote(ctx), mcp)
    subprocess.run(["systemctl", "stop", "paas-console.service", "paas-console-broker.service"], check=False)


def main() -> int:
    argparse.ArgumentParser(description=__doc__.splitlines()[0]).parse_args()
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    import integrations
    os.umask(0o022)
    ctx = pctl.Ctx()
    if pctl.edge_state(ctx) or pctl.TUNNEL_TOKEN.exists() or integrations.load_secret(ctx, "cloudflare"):
        print("this server has a domain, a tunnel or Cloudflare set up already: this test makes and removes them", file=sys.stderr)
        return 2
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Cloudflare)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    os.environ["PAAS_INTEGRATION_BASE_CLOUDFLARE"] = f"http://127.0.0.1:{srv.server_address[1]}"
    mcp = remote(ctx).read_text() if remote(ctx).exists() else None
    timer = subprocess.run(["systemctl", "is-active", "-q", "paas-watchdog.timer"], check=False).returncode == 0
    subprocess.run(["systemctl", "stop", "paas-watchdog.timer"], check=False)       # its looks would be counted with these
    try:
        for part in (cloudflare_side, others, connector):
            part(ctx)
    except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
        check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
    finally:
        away(ctx, mcp)
        if timer:
            subprocess.run(["systemctl", "start", "paas-watchdog.timer"], check=False)
        srv.shutdown()
        srv.server_close()
    failed = [r["check"] for r in ci.RESULTS if not r["ok"]]
    print(f"the domain and its tunnel: {len(ci.RESULTS) - len(failed)} of {len(ci.RESULTS)} passed"
          + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(ci.RESULTS) < CHECKS else 0


if __name__ == "__main__":
    sys.exit(main())
