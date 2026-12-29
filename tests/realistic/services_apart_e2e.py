#!/usr/bin/env python3
"""Two apps that use one data service, in its network on a real Docker (docs/services.md, R14-256 to R14-258, R14-260).

    sudo python3 tests/realistic/services_apart_e2e.py

A Valkey of its own and two apps with the same names for their parts, `web` and `worker`: one may not reach the internet and is open to
its owner alone, the other is open. Everything is taken away at the end.

  addresses    the service has its fixed address, and Docker gives the apps others, out of the half of the network that is theirs
  apart        neither app gets through to a container of the other, whose address it knows; both get to the service
  no_ipv6      their interfaces in that network have no other way to each other
  measured     without the fence the same request is answered, and the audit says so; `pctl registry-fence apply` closes it again
  together     the parts of one app reach each other there, and do so again within seconds after one got another address
  names        `web` is the app's own one in both of them, and never the other's
  own_names    the whole `hostname` of one app and its alias lead to it from its own parts, and nowhere from the other app's
  not_taken    the engine is stopped and a container of an app has its address: the other app does not get through to it either
  given_back   the watchdog starts the engine under its address, and the container is back under another one, with its names

One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import compose_import_e2e as ci  # noqa: E402
import pctl  # noqa: E402

CHECKS, SERVICE, SEALED, OPEN = 9, "aparte2e", "sealedapart", "openapart"       # Docker goes by the names: `s` comes after paas-svc-, `o` before
WHOLE, ALIAS = "pay.apart-e2e.example", "old-apart-name"
NET, REPO, SOURCE = f"paas-svc-{SERVICE}", "127.0.0.1:5000/apart-e2e", f"{ci.MIRROR}/busybox:1.37"
check, ctl = ci.check, ci.ctl


def docker(*args: str, ok: bool = True) -> str:
    r = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=300)
    if ok and r.returncode:
        raise RuntimeError(f"docker {args[0]}: {r.stderr.strip()[-300:]}")
    return (r.stdout + ("" if ok else r.stderr)).strip()


def container(app: str, part: str) -> str:
    return docker("ps", "--format", "{{.Names}}", "--filter", f"label=paas.app={app}", "--filter", f"label=paas.service={part}").split()[0]


def address(name: str) -> str:
    return json.loads(docker("inspect", name))[0]["NetworkSettings"]["Networks"].get(NET, {}).get("IPAddress", "")


def answer(name: str, host: str) -> str:
    """What the container `name` gets from the web part at `host`, "" when nothing answers within three seconds."""
    return docker("exec", name, "sh", "-c", f"wget -q -T 3 -O - http://{host}:8080/ 2>/dev/null || true")


def address_of(name: str, host: str) -> str:
    """Where the container `name` would go for `host`: an address, or "" when there is no such name."""
    said = docker("exec", name, "sh", "-c", f"nslookup -type=a {host} 2>/dev/null || true").partition(f"Name:\t{host}")[2].splitlines()
    return next((ln.split()[-1] for ln in said if ln.startswith("Address")), "")


def engine_answers(name: str, ip: str) -> bool:
    return docker("exec", name, "sh", "-c", f"echo PING | busybox nc -w 3 {ip} 6379 || true").startswith(("+PONG", "-NOAUTH"))


def within(seconds: int, what) -> bool:
    end = time.monotonic() + seconds
    while not (well := what()) and time.monotonic() < end:
        time.sleep(0.5)
    return well


def app_files(ctx, image: str) -> None:
    def part(app: str, serves: bool) -> dict:
        return {"image": image, "user": "10001:10001", "read_only": True, "tmpfs": ["/tmp:size=1m"],
                "command": ["sh", "-c", f"mkdir /tmp/www && echo {app} > /tmp/www/index.html && exec httpd -f -p 8080 -h /tmp/www" if serves else "exec sleep 1000000"],
                **({"healthcheck": {"test": ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/"], "interval": "15s", "start_interval": "1s",
                                    "start_period": "5s", "timeout": "3s", "retries": 3}} if serves else {}),
                **({"hostname": WHOLE, "networks": {"default": {"aliases": [ALIAS]}}} if serves and app == OPEN else {})}

    def write(repo: Path) -> None:
        for app, own in ((SEALED, 'egress = "none"\nprivate = true\n'), (OPEN, "")):
            d = repo / "apps" / app
            d.mkdir(parents=True)
            (d / "compose.yaml").write_text(json.dumps({"services": {"web": part(app, True), "worker": part(app, False)}}))
            (d / "paas.toml").write_text(f'name = "{app}"\nroute_service = "web"\nport = 8080\nhealth_path = "/"\n\n[defaults]\nmemory = "32m"\ncpus = 0.25\ndrain_seconds = 1\n{own}\n'
                                         f'[env.production]\nhosts = ["{app}.{ctx.p["domain"]}"]\n\n[bindings.CACHE_URL]\nservice = "{SERVICE}"\nkind = "valkey"\n\n[migration]\nkind = "none"\n')
    ci.commit(ctx, "two apps on one data service", write)


def finding() -> bool:
    r = subprocess.run(["pctl", "--json", "audit"], capture_output=True, text=True, timeout=300)
    got = json.loads(r.stdout)
    return any(f.get("kind") == "services_open" for f in (got if isinstance(got, list) else got.get("findings") or []))


def strangers(engine: str) -> None:
    web, worker, theirs, away = (container(a, s) for a, s in ((SEALED, "web"), (SEALED, "worker"), (OPEN, "web"), (OPEN, "worker")))
    at = {n: address(n) for n in (web, worker, theirs, away)}
    dynamic = ipaddress.ip_network(json.loads(docker("network", "inspect", NET))[0]["IPAM"]["Config"][0].get("IPRange") or "0.0.0.0/32")
    check("addresses", address(NET) == engine and engine.endswith(".10") and all(ipaddress.ip_address(a) in dynamic for a in at.values()), engine=engine, at=at)
    got = {"from the open one": answer(away, at[web]), "from the sealed one": answer(worker, at[theirs])}
    check("apart", not any(got.values()) and all(engine_answers(n, engine) for n in at), got=got)
    lines = {n: docker("exec", n, "sh", "-c", "cat /proc/net/if_inet6 2>/dev/null || true").splitlines() for n in at}
    check("no_ipv6", all(ln.split()[-1] == "lo" for said in lines.values() for ln in said), lines=lines)
    before = finding()
    subprocess.run(["nft", "delete", "table", "bridge", "paas_services"], check=False, timeout=30)
    open_, said = (answer(away, at[web]), answer(worker, at[theirs])), finding()
    rc, _ = ctl("registry-fence", "apply")
    check("measured", open_ == (SEALED, OPEN) and said and not before and rc == 0 and not finding() and not answer(away, at[web]), open=open_, said=said, before=before, rc=rc)
    together = answer(worker, at[web])
    docker("network", "disconnect", NET, web)
    docker("network", "connect", "--alias", "web", "--ip", engine.removesuffix(".10") + ".200", NET, web)
    again = within(15, lambda: answer(worker, address(web)) == SEALED)
    check("together", together == SEALED and again and address(web) != at[web] and not answer(away, address(web)), together=together, again=again, now=address(web))
    named = {a: sorted({answer(n, "web") for _ in range(12)}) for a, n in ((SEALED, worker), (OPEN, away))}
    check("names", named == {SEALED: [SEALED], OPEN: [OPEN]}, named=named)
    inside, outside = {n: answer(away, n) for n in (WHOLE, ALIAS)}, {n: address_of(worker, n) for n in (WHOLE, ALIAS)}
    own, front = docker("exec", theirs, "hostname", "-f"), address_of(away, WHOLE)
    check("own_names", inside == {WHOLE: OPEN, ALIAS: OPEN} and outside == {WHOLE: "", ALIAS: ""} and own == WHOLE and front, inside=inside, outside=outside, own=own, front=front)


def its_address(engine: str) -> None:
    web, away = container(SEALED, "web"), container(OPEN, "worker")
    subprocess.run(["systemctl", "stop", "paas-watchdog.timer", "paas-watchdog.service"], check=True, timeout=300)          # only our pass
    docker("stop", "-t", "10", NET)
    docker("network", "disconnect", NET, web)
    docker("network", "connect", "--alias", "web", "--alias", web, "--ip", engine, NET, web)
    check("not_taken", within(15, lambda: not answer(away, engine)) and address(web) == engine and not answer(away, engine), at=address(web))
    said = ctl("watchdog")[1]
    check("given_back", within(30, lambda: address(NET) == engine and engine_answers(away, engine)) and address(web) not in ("", engine)
          and within(15, lambda: answer(container(SEALED, "worker"), "web") == SEALED), said=said[-900:], at=address(web))


def away(ctx) -> None:
    if any((ctx.repo / "apps" / a).exists() for a in (SEALED, OPEN)):
        ci.commit(ctx, "the test's apps go", lambda repo: [shutil.rmtree(repo / "apps" / a, ignore_errors=True) for a in (SEALED, OPEN)])
        ctl("reconcile")
        for a in (SEALED, OPEN):
            ctl("destroy", a, "production", "--purge-volumes", "--yes")
    ctl("service", "delete", SERVICE, "--confirm", SERVICE)                        # keeps its data, which nobody needs
    docker("volume", "rm", f"{NET}-data", ok=False)
    for d in [Path("/etc/paas/services") / SERVICE, *(ctx.state / "services").glob(f".retired-{SERVICE}-*")]:
        shutil.rmtree(d, ignore_errors=True)


def main() -> int:
    argparse.ArgumentParser(description=__doc__.splitlines()[0]).parse_args()
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    os.umask(0o022)
    ctx = pctl.Ctx()
    try:
        rc, said = ctl("service", "create", "valkey", SERVICE, "--memory", "64m")
        if rc:
            raise RuntimeError(f"no service: {said[-600:]}")
        app_files(ctx, ci.own_copy(REPO, SOURCE))
        rc, said = ctl("reconcile")
        if not all(ctx.active(a, "production") for a in (SEALED, OPEN)):
            raise RuntimeError(f"the apps do not run (rc={rc}): {said[-900:]}")
        engine = json.loads((ctx.state / "services" / SERVICE / "service.json").read_text())["ip"]
        within(15, lambda: not answer(container(OPEN, "worker"), address(container(SEALED, "web"))))         # paas-routes has seen them
        strangers(engine)
        its_address(engine)
    except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
        check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
    finally:
        subprocess.run(["systemctl", "start", "paas-watchdog.timer"], check=False, timeout=60)
        away(ctx)
    failed = [r["check"] for r in ci.RESULTS if not r["ok"]]
    print(f"two apps on one data service: {len(ci.RESULTS) - len(failed)} of {len(ci.RESULTS)} passed"
          + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(ci.RESULTS) < CHECKS else 0


if __name__ == "__main__":
    sys.exit(main())
