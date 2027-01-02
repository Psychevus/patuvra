#!/usr/bin/env python3
"""An app that may go to some places only, on a real Docker with the server's own kernel and name server (docs/egress.md, R15-60).

    sudo python3 tests/realistic/egress_e2e.py

The "internet" is a network namespace of this server with addresses that are nobody's here, and a resolver that knows three names; so nothing leaves
the server. Everything is taken away at the end.

  in_force     the deploy loaded the rules, the interface has the name that they go by, the name server runs, and the audit has nothing to say
  allowed      a name of the list on its port, and an address of the list
  refused      at once: the name's other port, another address, the address of another name, and a question over the network to a resolver outside
  no_name      a name that is not in the list does not exist, the resolver was never asked for it, and `pctl egress` names all of this
  parts        the parts of the app reach each other by name, and the proxy reaches the app
  moves        the name gets another address: that one is open as soon as the app is told
  job          a job of the app has the same limits
  neighbour    an app without a list goes everywhere, and the name server does not answer it
  loaded_again another program throws the rules out: they are back within half a minute, and until then the audit says so
  stopped      without the name server nothing opens
  changed      another list counts as soon as the old release is gone, without a restart of anything else
  tried        `egress_try`: nothing is refused, and what would be is known
  opened       without a list: the rules and the name server are gone, and the app goes everywhere

One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import compose_import_e2e as ci  # noqa: E402
import egressdns  # noqa: E402
import egressrule  # noqa: E402
import pctl  # noqa: E402

CHECKS, APP, OTHER = 13, "egresse2e", "opene2e"
REPO, SOURCE = "127.0.0.1:5000/egress-e2e", f"{ci.MIRROR}/busybox:1.37"
NS, HERE, NET = "egress-e2e", "11.99.88.1", "11.99.88"                       # addresses that nobody announces to this server
NAME, SECOND = "api.egress-e2e.example", "other.egress-e2e.example"
WORK = Path("/run/egress-e2e")
DROP = Path("/run/systemd/system/paas-names.service.d/egress-e2e.conf")
check, ctl = ci.check, ci.ctl
ZONE = {NAME: f"{NET}.2", SECOND: f"{NET}.4"}
ASKED: list[str] = []


def sh(*cmd: str, ok: bool = True) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if ok and r.returncode:
        raise RuntimeError(f"{' '.join(cmd[:4])}: {r.stderr.strip()[-300:]}")
    return r.stdout.strip()


def resolver() -> None:
    import ipaddress
    import socket
    import struct
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((HERE, 53))
    while True:
        q, who = s.recvfrom(4096)
        name, kind, end = egressdns.question(q)
        ASKED.append(name.lower())
        a = ZONE.get(name.lower())
        found = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 5, 4) + ipaddress.IPv4Address(a).packed if a and kind == 1 else b""
        s.sendto(q[:2] + (b"\x81\x80" if a else b"\x81\x83") + b"\0\1" + struct.pack(">H", bool(found)) + b"\0\0\0\0" + q[12:end] + found, who)


def outside() -> subprocess.Popen:
    """The places that the app goes to, or not: four addresses that answer on 8443 and 80, each with its own address."""
    sh("ip", "netns", "add", NS)
    sh("ip", "link", "add", "egresse2e0", "type", "veth", "peer", "name", "egresse2e1", "netns", NS)
    sh("ip", "address", "add", f"{HERE}/24", "dev", "egresse2e0")
    sh("ip", "link", "set", "egresse2e0", "up")
    for i in (2, 3, 4, 5):
        sh("ip", "-n", NS, "address", "add", f"{NET}.{i}/24", "dev", "egresse2e1")
    sh("ip", "-n", NS, "link", "set", "egresse2e1", "up")
    sh("ip", "-n", NS, "route", "add", "default", "via", HERE)
    # socketserver's, not http.server's: that one asks for this server's own name before it listens, and in here no name server answers (R15-125)
    code = ("import http.server, socketserver, threading\nclass H(http.server.BaseHTTPRequestHandler):\n def do_GET(self):\n  b = self.connection.getsockname()[0].encode()\n"
            "  self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)\n def log_message(self, *a): pass\n"
            "class S(socketserver.ThreadingTCPServer):\n allow_reuse_address = daemon_threads = True\n"
            "for p in (80, 8443):\n threading.Thread(target=S(('0.0.0.0', p), H).serve_forever).start()\n")
    WORK.mkdir(exist_ok=True)
    (WORK / "resolv.conf").write_text(f"nameserver {HERE}\n")
    DROP.parent.mkdir(parents=True, exist_ok=True)
    DROP.write_text("[Service]\n" + "".join(f"BindReadOnlyPaths={WORK}/resolv.conf:{os.path.realpath(f)}\n" for f in egressdns.RESOLVERS if os.path.exists(f)))
    sh("systemctl", "daemon-reload")
    threading.Thread(target=resolver, daemon=True).start()
    return subprocess.Popen(["ip", "netns", "exec", NS, sys.executable, "-I", "-c", code])


def there() -> None:
    """Every place answers this server on both ports, before an app is asked what it reaches: a refusal by a place where nobody listens would prove nothing."""
    def silent() -> list[str]:
        to = [f"{NET}.{i}:{p}" for i in (2, 3, 4, 5) for p in (80, 8443)]
        return [x for x in to if sh("curl", "-s", "--noproxy", x.split(":")[0], "-m", "3", f"http://{x}/", ok=False) != x.split(":")[0]]
    if not within(30, lambda: not silent()):
        raise RuntimeError(f"the test's own places do not answer: {silent()}")


def container(app: str, part: str) -> str:
    return sh("docker", "ps", "--format", "{{.Names}}", "--filter", f"label=paas.app={app}", "--filter", f"label=paas.service={part}").split()[0]


def goes(name: str, to: str) -> tuple[str, float]:
    """(what answered, seconds)."""
    t = time.monotonic()
    got = sh("docker", "exec", name, "sh", "-c", f"wget -q -T 6 -O - http://{to}/ 2>/dev/null || true")
    return got, round(time.monotonic() - t, 1)


def finds(name: str, host: str, server: str = "") -> bool:
    return "Name:\t" in sh("docker", "exec", name, "sh", "-c", f"timeout 6 nslookup -type=a {host} {server} 2>/dev/null || true")


def within(seconds: int, what) -> bool:
    end = time.monotonic() + seconds
    while not (well := what()) and time.monotonic() < end:
        time.sleep(0.5)
    return bool(well)


def app_files(ctx, image: str, egress: str, other: bool = False) -> None:
    def part(serves: bool) -> dict:
        return {"image": image, "user": "10001:10001", "read_only": True, "tmpfs": ["/tmp:size=1m"],
                "command": ["sh", "-c", "mkdir /tmp/www && echo here > /tmp/www/index.html && exec httpd -f -p 8080 -h /tmp/www" if serves else "exec sleep 1000000"],
                **({"healthcheck": {"test": ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/"], "interval": "15s", "start_interval": "1s",
                                    "start_period": "5s", "timeout": "3s", "retries": 3}} if serves else {})}

    def write(repo: Path) -> None:
        for app, own in ((APP, egress), *(((OTHER, ""),) if other else ())):
            d = repo / "apps" / app
            d.mkdir(parents=True, exist_ok=True)
            (d / "compose.yaml").write_text(json.dumps({"services": {"web": part(True), "worker": part(False)}}))
            (d / "paas.toml").write_text(f'name = "{app}"\nroute_service = "web"\nport = 8080\nhealth_path = "/"\n\n[defaults]\nmemory = "32m"\ncpus = 0.25\ndrain_seconds = 1\n{own}\n'
                                         f'[env.production]\nhosts = ["{app}.{ctx.p["domain"]}"]\n\n[migration]\nkind = "none"\n\n'
                                         f'[jobs.looks]\nschedule = "0 5 1 1 *"\nservice = "worker"\ntimeout = "2m"\ncommand = ["sh", "-c", '
                                         f'"wget -q -T 6 -O - http://{NAME}:8443/; echo; wget -q -T 6 -O - http://{NET}.5:8443/ && echo OUT; true"]\n')
    ci.commit(ctx, f"{APP}: {egress or 'no list'}", write)
    before = (ctx.active(APP, "production") or {}).get("release")
    ci.a_pass()                           # as the timer does it: what a unit may not do shows only there
    if (ctx.active(APP, "production") or {}).get("release") in (None, before):
        raise RuntimeError("the app does not run: " + sh("journalctl", "-u", "paas-reconcile.service", "-n", "30", "--no-pager", "-o", "cat")[-1500:])


def told() -> dict:
    return next((r for r in json.loads(subprocess.run(["pctl", "--json", "egress", APP], capture_output=True, text=True, timeout=60).stdout) if r["env"] == "production"), {})


def finding() -> list[str]:
    got = json.loads(subprocess.run(["pctl", "--json", "audit"], capture_output=True, text=True, timeout=300).stdout)
    return [f["detail"] for f in (got if isinstance(got, list) else got.get("findings") or []) if f.get("kind") == "egress_open" or
            f.get("kind") == "exposed_socket" and str(egressrule.PORT) in str(f.get("detail"))]          # our own name server is none (R15-86)


def table() -> bool:
    return subprocess.run(["nft", "list", "table", "inet", egressrule.TABLE], capture_output=True, timeout=30).returncode == 0


def active() -> str:
    return sh("systemctl", "is-active", "paas-names.service", ok=False)


def limited(ctx) -> None:
    web, worker, other = container(APP, "web"), container(APP, "worker"), container(OTHER, "worker")
    net = json.loads(sh("docker", "network", "inspect", f"paas.{APP}.production.limited"))[0]
    link = net["Options"].get("com.docker.network.bridge.name")
    check("in_force", link == egressrule.link(net["Name"]) and Path("/sys/class/net", link).exists() and table() and active() == "active" and not finding() and told().get("enforced"),
          link=link, unit=active(), finding=finding(), told=told())
    got = {f"{NAME}:8443": goes(worker, f"{NAME}:8443"), f"{NET}.3:8443": goes(web, f"{NET}.3:8443")}
    check("allowed", [g[0] for g in got.values()] == [f"{NET}.2", f"{NET}.3"], got=got)
    got = {to: goes(worker, to) for to in (f"{NAME}:80", f"{NET}.3:80", f"{NET}.4:8443", f"{NET}.5:8443")}
    dns = finds(worker, NAME, f"{NET}.5"), finds(worker, NAME, HERE)
    check("refused", all(g[0] == "" and g[1] < 2 for g in got.values()) and dns == (False, False), got=got, dns=dns)
    ASKED.clear()
    none = finds(worker, SECOND), goes(worker, f"{SECOND}:8443")[0], finds(worker, "secret42.egress-e2e.example")
    words = {x["to"] for x in told()["refused"]} if within(40, lambda: SECOND in {x["to"] for x in told()["refused"]}) else set()
    check("no_name", none == (False, "", False) and not ASKED and {SECOND, "secret42.egress-e2e.example", f"{NET}.5:8443", f"{NET}.3:80"} <= words, none=none, asked=ASKED, words=sorted(words))
    inside = goes(worker, "web:8080")[0]
    front = sh("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-H", f"Host: {APP}.{ctx.p['domain']}", "http://127.0.0.1:8080/", ok=False)
    check("parts", inside == "here" and front == "200", inside=inside, front=front)
    ZONE[NAME] = f"{NET}.4"
    moved = within(20, lambda: goes(worker, f"{NAME}:8443")[0] == f"{NET}.4")
    check("moves", moved and goes(worker, f"{NAME}:80")[0] == "")
    rc, said = ctl("jobs", "run", APP, "production", "looks")
    log = said + ctl("jobs", "logs", APP, "production", "looks")[1]
    check("job", rc == 0 and f"{NET}.4" in log and "OUT" not in log, rc=rc, log=log[-600:])
    free = goes(other, f"{NET}.5:80")[0], finds(other, NAME, egressrule.SERVER)
    check("neighbour", free == (f"{NET}.5", False), free=free)
    sh("nft", "delete", "table", "inet", egressrule.TABLE)
    said = finding()
    back = within(30, table)
    check("loaded_again", said and back and goes(worker, f"{NET}.5:8443")[0] == "" and within(20, lambda: goes(worker, f"{NAME}:8443")[0] == f"{NET}.4") and not finding(), said=said, back=back)
    sh("systemctl", "stop", "paas-names.service")
    got = finds(worker, NAME), goes(worker, f"{NET}.5:8443")[0], goes(web, f"{NET}.3:8443")[0]
    sh("systemctl", "start", "paas-names.service")
    check("stopped", got == (False, "", f"{NET}.3") and within(20, lambda: finds(worker, NAME)), got=got)


def others(ctx, image: str) -> None:
    pid = sh("systemctl", "show", "-p", "MainPID", "--value", "paas-names.service")
    app_files(ctx, image, f'egress = ["{SECOND}:8443"]\n')
    worker = container(APP, "worker")
    now = lambda: (goes(worker, f"{SECOND}:8443")[0], goes(worker, f"{NET}.3:8443")[0], finds(worker, NAME))  # noqa: E731
    want = (f"{NET}.4", "", False)
    check("changed", within(60, lambda: now() == want) and sh("systemctl", "show", "-p", "MainPID", "--value", "paas-names.service") == pid, now=now())
    app_files(ctx, image, f'egress = ["{SECOND}:8443"]\negress_try = true\n')
    worker = container(APP, "worker")
    got = goes(worker, f"{NAME}:8443")[0], goes(worker, f"{NET}.5:80")[0]
    check("tried", got == (f"{NET}.4", f"{NET}.5") and within(40, lambda: {NAME, f"{NET}.5:80"} <= {x["to"] for x in told()["refused"]}) and told()["try"], got=got, told=told())
    app_files(ctx, image, "")
    worker = container(APP, "worker")
    gone = within(70, lambda: not table() and active() != "active")
    check("opened", gone and goes(worker, f"{NET}.5:80")[0] == f"{NET}.5" and not told(), table=table(), unit=active(), told=told())


def away(ctx, places: subprocess.Popen | None) -> None:
    if any((ctx.repo / "apps" / a).exists() for a in (APP, OTHER)):
        ci.commit(ctx, "the test's apps go", lambda repo: [shutil.rmtree(repo / "apps" / a, ignore_errors=True) for a in (APP, OTHER)])
        ctl("reconcile")
        for a in (APP, OTHER):
            ctl("destroy", a, "production", "--purge-volumes", "--yes")
    if places:
        places.kill()
        places.wait(10)
    sh("ip", "netns", "delete", NS, ok=False)
    sh("ip", "link", "delete", "egresse2e0", ok=False)
    shutil.rmtree(DROP.parent, ignore_errors=True)
    shutil.rmtree(WORK, ignore_errors=True)
    sh("systemctl", "daemon-reload", ok=False)


def main() -> int:
    argparse.ArgumentParser(description=__doc__.splitlines()[0]).parse_args()
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    os.umask(0o022)
    ctx, places = pctl.Ctx(), None
    try:
        places = outside()
        there()
        image = ci.own_copy(REPO, SOURCE)
        app_files(ctx, image, f'egress = ["{NAME}:8443", "{NET}.3:8443"]\n', other=True)
        limited(ctx)
        others(ctx, image)
    except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
        check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
    finally:
        away(ctx, places)
    failed = [r["check"] for r in ci.RESULTS if not r["ok"]]
    print(f"an app that may go to some places only: {len(ci.RESULTS) - len(failed)} of {len(ci.RESULTS)} passed" + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(ci.RESULTS) < CHECKS else 0


if __name__ == "__main__":
    sys.exit(main())
