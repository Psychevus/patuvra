#!/usr/bin/env python3
"""Two organizations on an installed server: who sees what, what their apps used, and what an auditor can check (docs/organizations.md, docs/usage.md, docs/audit.md).

    sudo python3 tests/realistic/org_e2e.py [--hour] [--host NAME]

Acme has one app, Zeta another. Mia manages Acme and joined through an invitation made over SSH; everybody else comes through Bridge. The people are requests to Bridge as it is installed, with
the web sign-in address as their Host; the visitors are requests to the front door; the counting is the platform's own timer.

  joined      a manager's account sees its organization's app and nothing else, and invites somebody after Bridge asked who is there
  apart       every address of Bridge that is about an app, asked by each manager about the other's app: refused. The other organization is not to be seen
  roles       who only reads cannot roll back, and the manager cannot make a reading account more than that. An admin can: the session that is open is told to sign in again, and after
              that the rollback works and visitors get the release before
  out         taken out, they see nothing with their next request
  figures     CPU time against what the shell in the container says that its own loop used; requests and bytes against a client that counted; the volume against the bytes that were written; memory
              against `docker stats`. The twin that did nothing has next to nothing
  test_event  `pctl usage --test` reaches a receiver that checks the signature as the Standard Webhooks specification says
  hour        (--hour: waits until the clock's hour is over) the receiver refuses twice and then takes it: each app once, with the figures of `pctl usage`; `--resend` sends the same ids
  export      a signed export of the server and one of Acme's part: `ssh-keygen -Y verify` alone accepts them, Zeta is not in Acme's, the next one follows, one changed byte is refused
  ended       the organization is removed: its app goes on, its people see nothing
  reach       Bridge's own user reaches what it is given and nothing more (`pctl broker-access check`)

Accounts, web sign-in, usage, keys and exports are put back as they were. One line of JSON for each check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import hmac
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import accounts_e2e as acc  # noqa: E402
import api_e2e as api  # noqa: E402
import appscope  # noqa: E402
import comeup_e2e  # noqa: E402
import compose_import_e2e as ci  # noqa: E402
import pctl  # noqa: E402
import usage  # noqa: E402

SHOP, BANK, WROTE, ASKED = "orgshop", "orgbank", 30 << 20, 137
check = acc.check


class Receiver:
    """A billing system: it checks the signature with code of its own before it believes anything."""

    def __init__(self):
        self.secret, self.got, self.ids, self.bad, self.refuse, self.lock = "", [], [], [], 0, threading.Lock()
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(outer.take(self.headers, body))
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_port}/usage"

    def take(self, h, body: bytes) -> int:
        with self.lock:
            mid, at = h["webhook-id"], h["webhook-timestamp"]
            want = base64.b64encode(hmac.new(base64.b64decode(self.secret[6:]), f"{mid}.{at}.".encode() + body, hashlib.sha256).digest()).decode()
            if f"v1,{want}" not in h["webhook-signature"].split(" ") or abs(time.time() - int(at)) > 300:
                self.bad.append(mid)
                return 401
            self.ids.append(mid)
            if self.refuse:
                self.refuse -= 1
                return 503
            self.got += json.loads(body)
            return 204


def deploy(ctx, key: str, app: str, image: str, says: str) -> None:
    api.APP = app
    new = api.ask(key, "/app", app=app)
    base = new[1].get("base") if new[0] == 200 and new[1].get("exists") else "new"
    code, did = api.apply(key, api.files(ctx, image, says, ("production",)), base)
    if code != 200 or (p := api.wait(key, did, "production")).get("result") != "active":
        raise RuntimeError(f"{app}: {code} {did if code != 200 else p}")


def container(app: str) -> str:
    return subprocess.run(["docker", "ps", "-q", "--filter", f"label=paas.app={app}"], capture_output=True, text=True, timeout=60).stdout.split()[0]


def inside(app: str, script: str, timeout: int = 120) -> str:
    r = subprocess.run(["docker", "exec", container(app), "sh", "-c", script], capture_output=True, text=True, timeout=timeout)
    if r.returncode:
        raise RuntimeError(f"{app}: {script[:60]}: {(r.stderr or r.stdout)[-300:]}")
    return r.stdout


def join(host: str, link: str, name: str) -> acc.Browser:
    b, token = acc.Browser(host), link.strip().rsplit("/", 1)[-1]
    inv = b.req("/api/session/invite", {"token": token})[1]
    b.secret = (inv.get("totp") or {}).get("secret") or acc.wl.new_secret()
    got = b.req("/api/session/invite/accept", {"token": token, "method": "password", "name": name, "password": acc.PHRASE, "code": b.next_code()})
    if not b.signed_in(got):
        raise RuntimeError(f"{name} could not join: {got}")
    return b


def link_in(said: str) -> str:
    return re.search(r"https://\S+/#/invite/[\w-]+", said).group(0)


def sees(b: acc.Browser) -> list[str]:
    return sorted(a["name"] for a in b.req("/api/overview")[1].get("apps", []))


def counted(ctx, app: str) -> dict:
    """The hours that are over and the one that is open, together."""
    rows = [r for _, rs in usage.hours(ctx, "", "9999") for r in rs if r["app"] == app]
    out = {"cpu": sum(r["cpu_seconds"] for r in rows), "requests": sum(r["requests"] for r in rows), "bytes": sum(r["response_bytes"] for r in rows), "memory": None, "storage": None}
    for hour in json.loads((ctx.state / "usage/open.json").read_text())["hours"].values():
        if r := hour.get(f"{app}/production"):
            out = {"cpu": out["cpu"] + r["cpu"] / 1e6, "requests": out["requests"] + r["n"], "bytes": out["bytes"] + r["bytes"], "memory": r["mem"] / r["s"] if r["s"] else None, "storage": r["size"] / r["size_s"] if r["size_s"] else None}
    return out


def after_the_next_looks(ctx, n: int) -> None:
    """The timer's own runs: n of them have begun and ended since now."""
    f = ctx.state / "usage/open.json"
    seen, end = {f.stat().st_mtime_ns if f.exists() else 0}, time.time() + 90 * n + 60
    while len(seen) <= n:
        time.sleep(2)
        if f.exists():
            seen.add(f.stat().st_mtime_ns)
        if time.time() > end:
            raise RuntimeError("the platform's timer does not count: " + subprocess.run(["journalctl", "-u", "paas-metrics.service", "-n", "8", "--no-pager"], capture_output=True, text=True, timeout=60).stdout[-900:])


def when_free(who, path: str, body: dict) -> tuple[int, dict]:
    """One change is made at a time: while a pass of the platform's own runs, a person is asked to try again in a moment."""
    for _ in range(60):
        got = who.sure(path, body)
        if got[0] != 409:
            break
        time.sleep(3)
    return got


def apart(ctx, mia: acc.Browser, eve: acc.Browser) -> None:
    let = {}
    for who, b, other, mine in (("mia", mia, BANK, SHOP), ("eve", eve, SHOP, BANK)):
        for path, how in appscope.SCOPED_GET.items():
            q = {"app": f"app={other}&env=production", "ref": f"ref={other}/production"}.get(how, f"{how}={other}&app={other}&env=production")
            let[f"{who} {path}"] = b.req(f"{path}?{q}")[0]
        let[f"{who} rolls back"] = b.sure("/api/rollback", {"app": other, "env": "production", "confirm": f"{other}/production"})[0]
        for path in ("/api/doctor", "/api/people", "/api/events", "/api/recovery"):
            let[f"{who} {path}"] = b.req(path)[0]
        let[f"{who} own log"] = 403 if b.req(f"/api/logs?app={mine}&env=production")[0] == 200 else "own log refused"
    wrong = {k: v for k, v in let.items() if v not in (403, 404)}
    said = json.dumps([mia.req(p) for p in ("/api/orgs", "/api/overview", "/api/usage", "/api/traffic", "/api/v1/environments")]).lower()
    no = [mia.sure("/api/org/invite", {"org": "zeta", "email": "x@example.com", "role": "read"}), mia.sure("/api/org/change", {"org": "acme", "apps": [SHOP, BANK]}), mia.sure("/api/org/make", {"org": "mine", "name": "Mine"})]
    check("apart", not wrong and "zeta" not in said and BANK not in said and all(st in (400, 403) for st, _ in no) and len(let) > 20, wrong=wrong, asked=len(let), no=no, leaks=[w for w in ("zeta", BANK) if w in said])


def figures(ctx) -> None:
    before = {a: counted(ctx, a) for a in (SHOP, BANK)}
    burned = inside(SHOP, "timeout 40 sh -c 'while :; do :; done'; times")
    mine = sum(int(m) * 60 + float(s) for m, s in re.findall(r"(\d+)m([\d.]+)s", burned.strip().splitlines()[-1]))
    size = 0
    for _ in range(ASKED):
        with urllib.request.urlopen(ci.request(ctx, SHOP, "/"), timeout=30) as r:
            size += len(r.read())
    stats = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", container(SHOP)], capture_output=True, text=True, timeout=60).stdout
    m = re.match(r"([\d.]+)([KMG]i?)B", stats)
    docker_says = float(m[1]) * {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30}[m[2][0]] if m else 0
    after_the_next_looks(ctx, 4)                                            # a minute's requests are counted when the log has all of them
    now = {a: counted(ctx, a) for a in (SHOP, BANK)}
    d = {a: {k: now[a][k] - before[a][k] for k in ("cpu", "requests", "bytes")} for a in now}
    got = {"cpu_s": round(d[SHOP]["cpu"] - d[BANK]["cpu"], 2), "cpu_by_the_shell_s": round(mine, 2), "twin_cpu_s": round(d[BANK]["cpu"], 2), "requests": d[SHOP]["requests"], "asked": ASKED, "bytes": d[SHOP]["bytes"], "read": size,
           "storage": round(now[SHOP]["storage"] or 0), "written": WROTE, "memory": round(now[SHOP]["memory"] or 0), "docker_stats": round(docker_says), "twin_requests": d[BANK]["requests"]}
    print(json.dumps({"measured": got}), flush=True)
    check("figures", mine > 4 and abs(got["cpu_s"] - mine) < 0.1 * mine + 0.5 and got["requests"] == ASKED and got["bytes"] == size and d[BANK]["requests"] == 0 and got["twin_cpu_s"] < 0.2 * mine
          and abs(got["storage"] - WROTE) < 0.02 * WROTE and docker_says and abs(got["memory"] - docker_says) < 0.35 * docker_says + (1 << 20), **got)


def hour(ctx, to: Receiver) -> None:
    to.got.clear()
    to.ids.clear()
    to.refuse = 2
    end = (int(time.time()) // 3600 + 1) * 3600
    while time.time() < end + 900 and {e["data"]["app"] for e in to.got} < {SHOP, BANK}:
        time.sleep(5)
    def ours() -> list[dict]:                          # the server may have other apps, and says their hours too
        return [e for e in to.got if e["data"]["app"] in (SHOP, BANK)]
    got = ours()
    first = got[0]["data"]["from"] if got else ""
    said = json.loads(acc.pctl("--json", "usage", "--since", first or "2026-01-01", "--by", "hour"))
    same = {r["app"]: r for r in said["rows"] if r["period"] == first[:13]}
    keys = ("minutes", "cpu_seconds", "memory_gib_hours", "storage_gib_hours", "requests", "response_bytes")
    whose = {e["data"]["app"]: (e["data"]["organization"], e["subject"]) for e in got}
    ids = [e["id"] for e in got]
    again = json.loads(acc.pctl("--json", "usage", "--resend", first)) if first else {}
    until = time.time() + 200
    while time.time() < until and len(ours()) < 2 * len(got):
        time.sleep(3)
    check("hour", len(got) == 2 and len(set(ids)) == 2 and whose == {SHOP: ("acme", "cus_1"), BANK: ("zeta", "zeta")} and all(e["data"][k] == same[e["data"]["app"]][k] for e in got for k in keys) and len(to.ids) >= 3
          and len(set(to.ids)) == 1 and not to.bad and sorted(e["id"] for e in ours()) == sorted(ids * 2) and not said["failing"], whose=whose, ids=ids, messages=to.ids, bad=to.bad, usage=same, events=[e["data"] for e in got], again=again, all=[e["id"] for e in to.got], failing=said.get("failing"))


def export(ctx, t: Path, since: str) -> None:
    def openssh(f: Path) -> int:
        return subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(t / "signers"), "-I", "patuvra-audit", "-n", "patuvra-audit", "-s", f"{f}.sig"], input=f.read_bytes(), capture_output=True, timeout=60).returncode

    def verify(*fs: Path) -> tuple[int, dict]:
        r = subprocess.run(["pctl", "--json", "events", "verify", *map(str, fs)], capture_output=True, text=True, timeout=120)
        return r.returncode, json.loads(r.stdout)
    time.sleep(12)
    a, b, c = t / "all.jsonl", t / "acme.jsonl", t / "acme2.jsonl"
    all_ = json.loads(acc.pctl("--json", "events", "export", "--sign", "--since", since, "--out", str(a)))
    acme = json.loads(acc.pctl("--json", "events", "export", "--sign", "--org", "acme", "--since", since, "--out", str(b)))
    acc.pctl("org", "change", "acme", "Acme AG")
    time.sleep(12)
    acc.pctl("events", "export", "--sign", "--org", "acme", "--since", "last", "--out", str(c))
    (t / "signers").write_text("patuvra-audit " + acc.pctl("events", "key"))
    alone, (rc, said) = [openssh(f) for f in (a, b, c)], verify(a, b, c)
    kinds = [json.loads(x).get("event") for x in b.read_text().splitlines()]
    units = set(all_["by_source"])
    raw = c.read_bytes()
    c.write_bytes(raw.replace(b"Acme AG", b"Acme XX", 1))
    changed, (rc2, said2) = openssh(c), verify(a, b, c)
    check("export", alone == [0, 0, 0] and rc == 0 and not said["gaps"] and BANK not in b.read_text() and "zeta" not in b.read_text() and {"org.person", "user.invited", "deploy.succeeded"} <= set(kinds) and all_["events"] > acme["events"]
          and any(u.endswith(".service") for u in units) and b"Acme AG" in raw and changed != 0 and rc2 == 1 and [x["ok"] for x in said2["files"]] == [True, True, False], alone=alone, verify=said, kinds=sorted({str(k) for k in kinds}), units=sorted(units), changed=changed, after=said2)


def life(ctx, host: str, key: str, t: Path, hourly: bool) -> None:
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    image = ci.own_copy(f"127.0.0.1:5000/{SHOP}", comeup_e2e.BUSYBOX)
    for app, says in ((SHOP, "one"), (SHOP, "two"), (BANK, "bank")):
        deploy(ctx, key, app, image, says)
    inside(SHOP, f"dd if=/dev/urandom of=/kept/data bs=1M count={WROTE >> 20} 2>/dev/null; sync")
    acc.pctl("org", "make", "acme", "Acme GmbH", "--customer", "cus_1")
    acc.pctl("org", "apps", "acme", SHOP)
    acc.pctl("org", "make", "zeta", "Zeta")
    acc.pctl("org", "apps", "zeta", BANK)
    to = Receiver()
    to.secret = json.loads(acc.pctl("--json", "usage", "--url", to.url))["secret"]

    mia = join(host, link_in(acc.pctl("org", "invite", "acme", "mia@example.com", "manager")), "Mia")
    eve = join(host, link_in(acc.pctl("org", "invite", "zeta", "eve@example.com", "manager")), "Eve")
    alone = mia.req("/api/org/invite", {"org": "acme", "email": "lee@example.com", "role": "read"})
    st, out = mia.sure("/api/org/invite", {"org": "acme", "email": "lee@example.com", "role": "read"})
    lee = join(host, out.get("link", ""), "Lee")
    check("joined", (sees(mia), sees(eve), sees(lee)) == ([SHOP], [BANK], [SHOP]) and bool(alone[1].get("again")) and st == 200, mia=sees(mia), eve=sees(eve), lee=sees(lee), alone=alone)
    apart(ctx, mia, eve)

    back = {"app": SHOP, "env": "production", "confirm": f"{SHOP}/production"}
    first = lee.req("/api/rollback", back)
    uid = next(x["id"] for x in mia.req("/api/orgs")[1]["orgs"][0]["people"] if x["email"] == "lee@example.com")
    ceiling = mia.sure("/api/org/person", {"org": "acme", "id": uid, "role": "deploy"})          # Lee's account may only read on this server: an admin raises it
    acc.pctl("org", "person", "acme", "lee@example.com", "deploy")
    told = lee.sure("/api/rollback", back)
    again = lee.signed_in(lee.req("/api/session/login", {"email": "lee@example.com", "password": acc.PHRASE, "code": lee.next_code()}))
    then, says = when_free(lee, "/api/rollback", back), api.served(ctx, SHOP)
    check("roles", first[0] == 403 and ceiling[0] == 400 and "admin of the server" in ceiling[1]["error"] and told[0] == 403 and "in again" in told[1]["error"] and again and then[0] == 200 and says == "one",
          first=first, ceiling=ceiling, told=told, again=again, then=then, says=says)
    st, out = mia.req("/api/org/leave", {"org": "acme", "id": uid})
    check("out", st == 200 and sees(lee) == [] and lee.req(f"/api/logs?app={SHOP}&env=production")[0] == 403, status=st, answer=out, lee=sees(lee))

    after_the_next_looks(ctx, 2)
    figures(ctx)
    r = subprocess.run(["pctl", "--json", "usage", "--test"], capture_output=True, text=True, timeout=120)
    check("test_event", r.returncode == 0 and to.got[-1]["type"] == "patuvra.usage.test" and not to.bad, said=r.stdout + r.stderr, bad=to.bad)
    if hourly:
        hour(ctx, to)
    export(ctx, t, since)
    acc.pctl("org", "remove", "acme")
    r = subprocess.run(["pctl", "broker-access", "check"], capture_output=True, text=True, timeout=120)
    check("ended", api.served(ctx, SHOP) == "one" and sees(mia) == [] and sees(eve) == [BANK], says=api.served(ctx, SHOP), mia=sees(mia), eve=sees(eve))
    check("reach", r.returncode == 0 and "needs" not in r.stdout, said=(r.stdout + r.stderr)[-600:])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--hour", action="store_true", help="wait until the clock's hour is over, and look at what is sent then")
    ap.add_argument("--host", default="bridge.orgs.test", help="the web sign-in address for the time of the test")
    args = ap.parse_args()
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    os.umask(0o022)
    ctx = pctl.Ctx()
    if usage.on(ctx.p) or (ctx.state / "usage").exists() or (ctx.state / "audit").exists():
        print("this server counts or has counted usage, or has signed exports: the test needs one that has not", file=sys.stderr)
        return 2
    key = json.loads(acc.pctl("--json", "api-key", "add", "e2e orgs", "--role", "admin", "--days", "1"))
    with tempfile.TemporaryDirectory(prefix="orgs-e2e-") as t:
        try:
            acc.with_accounts_of_its_own(args.host, lambda host: life(ctx, host, key["key"], Path(t), args.hour))
        finally:
            acc.pctl("usage", "--off")
            for d in ("usage", "audit"):
                shutil.rmtree(ctx.state / d, ignore_errors=True)
            for f in ("usage-secret", "audit-signing", "audit-signing.pub"):
                (acc.KEYS / f).unlink(missing_ok=True)
            ci.ctl("api-key", "revoke", key["id"])
            ci.away(ctx, SHOP, BANK)
            for app in (SHOP, BANK):
                api.APP = app
                for v in api.volumes("production"):
                    with contextlib.suppress(subprocess.SubprocessError):
                        subprocess.run(["docker", "volume", "rm", v], capture_output=True, timeout=60)
    return acc.verdict("organizations on an installed server", 10 if args.hour else 9)


if __name__ == "__main__":
    sys.exit(main())
