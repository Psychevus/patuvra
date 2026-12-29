#!/usr/bin/env python3
"""An app that needs time to come up, and one that only its own health check likes (docs/onboarding.md, R14-271, R14-278, R14-290).

    sudo python3 tests/realistic/comeup_e2e.py

MariaDB listens nowhere until its first setup is done, and one that is stopped in the middle of it never comes up again. The web beside
it is BusyBox. Both apps are taken away at the end.

  waited_for   a web that ends as long as its database takes no connection: live after one `pctl import compose --yes`, and it had ended before
  finished     a web that fails for its own reason beside a database in its first setup: refused, and the corrected release is live on that database
  no_visitor   a new release that is healthy and has errors for visitors is refused, and none of the visitors of the app got one
  not_yet      one that says 503 for twelve seconds after its start goes live, and no visitor got that either
  at_work      one that works for half a minute before it listens goes live, though its health check gave it ten seconds; one that only sleeps is given up

One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import collections
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import compose_import_e2e as ci  # noqa: E402
import pctl  # noqa: E402

CHECKS, WITH_DB, ALONE = 5, "comeupdb", "comeupweb"
BUSYBOX = f"{ci.MIRROR}/busybox:1.37"
check, ctl = ci.check, ci.ctl
WEB = "mkdir -p /tmp/www && echo it is here > /tmp/www/index.html && exec httpd -f -p 8080 -h /tmp/www"
NEEDS_IT = f"busybox nc -z db 3306 || {{ echo no database yet; exit 1; }}; {WEB}"
FILE = f"""services:
  web:
    image: {BUSYBOX}
    command: ["sh", "-c", "%s"]
    restart: always
    ports: ["8080:8080"]
    depends_on: [db]
  db:
    image: {ci.MIRROR}/mariadb:11.4.4
    restart: always
    environment: {{MARIADB_ROOT_PASSWORD: a-test, MARIADB_DATABASE: kept}}
    volumes: ["data:/var/lib/mysql"]
volumes:
  data:
"""
# One connection: what each mode answers, and that is not what the health check asks for.
ANSWER = """read -r _ path _
while read -r line && [ "${line%?}" ]; do :; done
s="200 OK"
case "$path $MODE" in /healthz*) ;; *error) s="500 Error";; *late) [ $(cut -d. -f1 /proc/uptime) -ge $((BEGAN + 12)) ] || s="503 Not yet";; esac
printf 'HTTP/1.1 %s\\r\\nConnection: close\\r\\nContent-Type: text/plain\\r\\nContent-Length: %s\\r\\n\\r\\n%s\\n' "$s" $((${#MODE} + 1)) "$MODE"
"""
SERVES = ('export BEGAN=$(cut -d. -f1 /proc/uptime); while [ "$MODE" = works ] && [ $(cut -d. -f1 /proc/uptime) -lt $((BEGAN + 30)) ]; do :; done; '
          '[ "$MODE" != sleeps ] || sleep 900; exec busybox nc -lk -p 8080 -e sh -c "$ANSWER"')


def said_by(app: str, part: str) -> str:
    return subprocess.run(["journalctl", "-t", f"paas/{app}/production/{part}", "-o", "cat", "--no-pager"], capture_output=True, text=True, timeout=60).stdout


def imported(d: Path, web: str) -> tuple[int, str]:
    f = d / "comeup.yaml"
    f.write_text(FILE % web)
    return ctl("import", "compose", str(f), "--name", WITH_DB, "--memory", "256m", "--yes")


def waited_for(ctx, d: Path) -> None:
    rc, said = imported(d, NEEDS_IT)
    early, code = said_by(WITH_DB, "web").count("no database yet"), ci.page(ctx, WITH_DB, "/")[0] if rc == 0 else 0
    check("waited_for", rc == 0 and early > 0 and code == 200, rc=rc, early=early, code=code, said=said[-1200:], db=said_by(WITH_DB, "db")[-600:])
    ci.away(ctx, WITH_DB)


def finished(ctx, d: Path) -> None:
    rc, said = imported(d, "echo its settings are missing; exit 3")
    why = ctl("explain", WITH_DB, "production")[1]
    ci.commit(ctx, "with its settings", lambda repo: ci.change(repo / "apps" / WITH_DB / "compose.yaml", "echo its settings are missing; exit 3", NEEDS_IT))
    rc2, said2 = ctl("deploy", WITH_DB, "production")
    r = subprocess.run(["docker", "exec", ci.container(ctx, WITH_DB, "db"), "mariadb", "-uroot", "-pa-test", "-N", "-e", "SHOW DATABASES LIKE 'kept'"],
                       capture_output=True, text=True, timeout=60) if rc2 == 0 else None
    check("finished", rc == 1 and "its settings are missing" in why and rc2 == 0 and r is not None and "kept" in r.stdout and ci.page(ctx, WITH_DB, "/")[0] == 200,
          first=said[-600:], why=why[-600:], second=said2[-900:], db=said_by(WITH_DB, "db")[-600:])


def release(ctx, image: str, mode: str, **health) -> tuple[int, str]:
    """This mode as a new release of the app without a database, committed and deployed. `health`: what its health check says otherwise."""
    web = {"image": image, "user": "10001:10001", "read_only": True, "tmpfs": ["/tmp:size=1m"], "environment": {"MODE": mode, "ANSWER": ANSWER.replace("$", "$$")},
           "command": ["sh", "-c", SERVES.replace("$", "$$")],
           "healthcheck": {"test": ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/healthz"], "interval": "15s", "start_interval": "1s",
                           "start_period": "5s", "timeout": "3s", "retries": 3, **health}}

    def write(repo: Path) -> None:
        d = repo / "apps" / ALONE
        d.mkdir(parents=True, exist_ok=True)
        (d / "compose.yaml").write_text(json.dumps({"services": {"web": web}}))
        (d / "paas.toml").write_text(f'name = "{ALONE}"\nroute_service = "web"\nport = 8080\nhealth_path = "/"\n\n[defaults]\nmemory = "32m"\ncpus = 0.25\ndrain_seconds = 1\n'
                                     f'wait_timeout = 60\n\n[env.production]\nhosts = ["{ALONE}.{ctx.p["domain"]}"]\n\n[migration]\nkind = "none"\n')
    ci.commit(ctx, f"{ALONE}: {mode}", write)
    return ctl("deploy", ALONE, "production")


class Visitors(threading.Thread):
    """Eight requests a second (or one `every` so many) for the app's first page, whatever becomes of the last one."""

    def __init__(self, ctx, app: str = ALONE, every: float = 0.125, patience: float = 5):
        super().__init__(daemon=True)
        self.at, self.host, self.got, self.end = ctx.p["proxy_url"].rstrip("/") + "/", f"{app}.{ctx.p['domain']}", collections.Counter(), threading.Event()
        self.every, self.patience = every, patience

    def one(self) -> None:
        try:
            with urllib.request.urlopen(urllib.request.Request(self.at, headers={"Host": self.host}), timeout=self.patience) as r:
                self.got[str(r.status)] += 1
        except urllib.error.HTTPError as e:
            self.got[str(e.code)] += 1
            e.close()
        except OSError as e:
            self.got[type(e).__name__] += 1

    def run(self) -> None:
        each = []
        while not self.end.wait(self.every):
            each.append(threading.Thread(target=self.one, daemon=True))
            each[-1].start()
        for t in each:
            t.join(self.patience + 1)

    def __enter__(self):
        self.start()
        time.sleep(1)
        return self

    def __exit__(self, *_):
        time.sleep(1)
        self.end.set()
        self.join(30)


def visited(ctx) -> None:
    image = ci.own_copy(f"127.0.0.1:5000/{ALONE}", BUSYBOX)
    rc0, said0 = release(ctx, image, "good")
    serving = (ctx.active(ALONE, "production") or {}).get("release")
    with Visitors(ctx) as v:
        rc, said = release(ctx, image, "error")
    why = ctl("explain", ALONE, "production")[1]
    check("no_visitor", rc0 == 0 and rc == 1 and set(v.got) == {"200"} and v.got["200"] > 20 and (ctx.active(ALONE, "production") or {}).get("release") == serving
          and "answers its health_path with 500" in why, first=said0[-600:], rc=rc, said=said[-600:], got=dict(v.got), why=why[-600:])
    with Visitors(ctx) as v:
        began = time.monotonic()
        rc, said = release(ctx, image, "late")
    now = ci.page(ctx, ALONE, "/")
    check("not_yet", rc == 0 and set(v.got) == {"200"} and v.got["200"] > 80 and time.monotonic() - began > 12 and now == (200, "late\n"),
          rc=rc, said=said[-600:], got=dict(v.got), now=now)
    took, end = {}, {}
    for mode in ("works", "sleeps"):
        began = time.monotonic()
        end[mode] = release(ctx, image, mode, interval="5s", start_period="0s", retries=2)
        took[mode] = round(time.monotonic() - began, 1)
    check("at_work", end["works"][0] == 0 and took["works"] > 30 and end["sleeps"][0] == 1 and took["sleeps"] < 45 and ci.page(ctx, ALONE, "/") == (200, "works\n"),
          took=took, works=end["works"][1][-900:], sleeps=end["sleeps"][1][-600:])


def main() -> int:
    argparse.ArgumentParser(description=__doc__.splitlines()[0]).parse_args()
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    os.umask(0o022)
    ctx = pctl.Ctx()
    with tempfile.TemporaryDirectory(prefix="comeup-") as d:
        for app, part in ((WITH_DB, lambda: waited_for(ctx, Path(d))), (WITH_DB, lambda: finished(ctx, Path(d))), (ALONE, lambda: visited(ctx))):
            try:
                part()
            except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
                check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
            finally:
                ci.away(ctx, app)
    failed = [r["check"] for r in ci.RESULTS if not r["ok"]]
    print(f"what a deploy waits for: {len(ci.RESULTS) - len(failed)} of {len(ci.RESULTS)} passed" + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(ci.RESULTS) < CHECKS else 0


if __name__ == "__main__":
    sys.exit(main())
