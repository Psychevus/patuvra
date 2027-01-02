#!/usr/bin/env python3
"""The versioned API on an installed server, asked as a program asks it (docs/api-v1.md).

    sudo python3 tests/realistic/api_e2e.py

With keys that it makes itself, an app comes, changes, loses an environment and goes, through the broker, root's units, a signed commit and reconcile. The app and the
keys are taken away at the end.

  keys          a reader reads and changes nothing; Bridge's own user can read the list of keys and not change it, and the list has no key in it
  document      every answer of the server is as openapi.json says, and the server's own document is that of this version
  review        a review says what would happen, names what the validator refuses, and changes nothing in Git
  comes         an app that was not there is committed, signed, and answers at its public name when /progress says that it is done
  stale         a change that goes by files which somebody else changed since is refused, and Git keeps the other one's
  fewer         an environment that leaves the files goes on running, and with `end` its containers go; its volume stays
  goes          the app is out of Git and its containers are gone, and its volumes are there still
  ends          a key that was revoked opens nothing from the next request on, and says so
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import apikeys  # noqa: E402
import apiv1  # noqa: E402
import comeup_e2e  # noqa: E402
import compose_import_e2e as ci  # noqa: E402
import pctl  # noqa: E402

APP, CHECKS, AT = "apiapp", 8, "http://127.0.0.1:7070"
check = ci.check
WEB = "mkdir -p /tmp/www && echo \"$SAYS\" > /tmp/www/index.html && exec httpd -f -p 8080 -h /tmp/www"


def ask(key: str, path: str, body: dict | None = None, **query) -> tuple[int, dict]:
    at = f"{AT}{apiv1.BASE}{path}" + (f"?{urllib.parse.urlencode(query)}" if query else "")
    req = urllib.request.Request(at, data=None if body is None else json.dumps(body).encode(), headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=900) as r:
            code, out = r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)
    if path in apiv1.ROUTES and (why := apiv1.wrong(apiv1.ROUTES[path][4], out, path)):
        BAD.append(why)
    SEEN.add(path)
    return code, out


BAD: list[str] = []
SEEN: set[str] = set()


def files(ctx, image: str, says: str, envs=("production", "qa")) -> dict:
    web = {"image": image, "user": "10001:10001", "read_only": True, "tmpfs": ["/tmp:size=1m"], "command": ["sh", "-c", WEB.replace("$", "$$")], "environment": {"SAYS": says}, "volumes": ["kept:/kept"],
           "healthcheck": {"test": ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/"], "interval": "5s", "start_interval": "1s", "start_period": "20s", "timeout": "4s", "retries": 3}}
    head = f'name = "{APP}"\nroute_service = "web"\nport = 8080\nhealth_path = "/"\n\n[defaults]\nmemory = "32m"\ncpus = 0.25\ndrain_seconds = 1\n\n[migration]\nkind = "none"\n'
    return {"compose.yaml": json.dumps({"services": {"web": web}, "volumes": {"kept": {}}}, indent=1) + "\n",
            "paas.toml": head + "".join(f'\n[env.{e}]\nhosts = ["{APP}{"" if e == "production" else "-" + e}.{ctx.p["domain"]}"]\n' for e in envs)}


def head(ctx) -> str:
    return subprocess.run(["git", "-C", ctx.p["repo_url"], "rev-parse", ctx.p["repo_branch"]], capture_output=True, text=True, timeout=60).stdout.strip()


def apply(key: str, f: dict, base: str, **more) -> tuple[int, dict]:
    """One change is made at a time: a busy server is asked again."""
    for _ in range(60):
        code, out = ask(key, "/app/apply", {"app": APP, "files": f, "base": base, **more})
        if code != 409:
            return code, out
        time.sleep(3)
    return code, out


def wait(key: str, did: dict, env: str) -> dict:
    p: dict = {}
    for _ in range(120):
        code, p = ask(key, "/progress", app=APP, env=env, commit=did["commit"], unit=did["unit"], since=did["since"])
        if code != 200 or p["done"]:
            return p
        time.sleep(2)
    return p


def served(ctx, name: str = APP) -> str:
    try:
        with urllib.request.urlopen(ci.request(ctx, name, "/"), timeout=20) as r:
            return r.read(200).decode().strip()
    except OSError as e:
        return str(e)


def running(env: str) -> list[str]:
    return subprocess.run(["docker", "ps", "-aq", "--filter", f"label=paas.app={APP}", "--filter", f"label=paas.env={env}"], capture_output=True, text=True, timeout=60).stdout.split()


def volumes(env: str) -> list[str]:
    import removal
    return removal.volumes(pctl, APP, env)


def life(ctx, admin: str, reader: str) -> None:
    image = ci.own_copy(f"127.0.0.1:5000/{APP}", comeup_e2e.BUSYBOX)
    one, two = files(ctx, image, "one"), files(ctx, image, "two")
    kept = ctx.state / "api" / "keys.json"
    as_broker = lambda *cmd: subprocess.run(["runuser", "-u", "paas-broker", "--", *cmd], capture_output=True, text=True, timeout=60)  # noqa: E731
    reads, writes = as_broker("cat", str(kept)), as_broker("sh", "-c", f"echo x >> {kept}; echo x > {kept.parent}/other")
    no = [ask(reader, "/app/apply", {"app": APP, "files": one, "base": "new"}), ask(reader, "/app/remove", {"app": APP, "confirm": APP}), ask("pva_" + "x" * 43, "/server")]
    check("keys", ask(reader, "/server")[0] == 200 and [c for c, _ in no] == [403, 403, 401] and reads.returncode == 0 and admin not in reads.stdout and writes.returncode != 0
          and not (kept.parent / "other").exists(), no=no, reads=reads.returncode, writes=writes.stderr[-200:])

    before = head(ctx)
    code, bad = ask(admin, "/app/review", {"app": APP, "files": {**one, "paas.toml": one["paas.toml"].replace(f"{APP}.{ctx.p['domain']}", f"{APP}.elsewhere.example", 1)}})
    code2, good = ask(admin, "/app/review", {"app": APP, "files": one})
    check("review", (code, code2) == (200, 200) and not bad["validation"]["ok"] and good["validation"]["ok"] and good["new"] and sorted(good["environments"]) == ["production", "qa"] and head(ctx) == before,
          bad=bad.get("validation"), good=good.get("validation"))

    code, did = apply(admin, one, "new")
    if code != 200:
        raise RuntimeError(f"apply: {code} {did}")
    ends = {e: wait(reader, did, e) for e in ("production", "qa")}
    signed = subprocess.run(["pctl", "--json", "releases", APP, "production"], capture_output=True, text=True, timeout=60)
    who = subprocess.run(["git", "-C", ctx.p["repo_url"], "log", "-1", "--format=%s", did["commit"]], capture_output=True, text=True, timeout=60).stdout.strip()
    says = served(ctx)
    check("comes", all(p.get("result") == "active" for p in ends.values()) and says == "one" and "API by e2e admin" in who, ends=ends, says=says, commit=who, releases=signed.stdout[-300:])

    now = ask(reader, "/app", app=APP)[1]
    code, theirs = apply(admin, two, now["base"])
    wait(reader, theirs, "production")
    refused = ask(admin, "/app/apply", {"app": APP, "files": files(ctx, image, "three"), "base": now["base"]})
    for path, more in (("/environments", {}), ("/releases", {"app": APP, "env": "production"}), ("/logs", {"app": APP, "env": "production"}), ("/events", {"limit": "50"}), ("/doctor", {}), ("/usage", {}), ("/me", {}), ("/logs/follow", {"app": APP, "env": "production", "wait": "0"})):
        ask(reader, path, **more)
    check("stale", code == 200 and refused[0] == 400 and "reviewed" in refused[1]["error"] and served(ctx) == "two" and ask(reader, "/app", app=APP)[1]["files"] == two, refused=refused, says=served(ctx))

    less = files(ctx, image, "two", ("production",))
    rev = ask(admin, "/app/review", {"app": APP, "files": less})[1]
    code, did = apply(admin, less, rev["base"], end=["qa"])
    gone, stay = running("qa"), volumes("qa")
    check("fewer", rev["leaves"] == ["qa"] and code == 200 and not gone and len(stay) == 1 and [e["volumes_kept"] for e in did["ended"]] == [stay] and served(ctx) == "two", did=did, gone=gone, stay=stay)

    for _ in range(60):
        code, end = ask(admin, "/app/remove", {"app": APP, "confirm": APP})
        if code != 409:
            break
        time.sleep(3)
    left = subprocess.run(["git", "-C", ctx.p["repo_url"], "ls-tree", "--name-only", ctx.p["repo_branch"], f"apps/{APP}/"], capture_output=True, text=True, timeout=60).stdout
    check("goes", code == 200 and not left and not running("production") and len(volumes("production")) == 1, end=end, left=left)

    own = json.load(urllib.request.urlopen(urllib.request.Request(f"{AT}{apiv1.BASE}/openapi.json", headers={"Authorization": f"Bearer {reader}"}), timeout=60))
    missed = {r for r in apiv1.ROUTES} - SEEN - {"/rollback", "/approve", "/login", "/login/token", "/logout"}
    check("document", not BAD and own == json.loads((ROOT / "docs" / "openapi.json").read_text()) and not missed, wrong=BAD[:5], missed=sorted(missed))


def main() -> int:
    argparse.ArgumentParser(description=__doc__.splitlines()[0]).parse_args()
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    os.umask(0o022)
    ctx = pctl.Ctx()
    keys = {role: json.loads(subprocess.run(["pctl", "--json", "api-key", "add", f"e2e {role}", "--role", role, "--days", "1"], capture_output=True, text=True, timeout=60).stdout) for role in ("admin", "read")}
    try:
        life(ctx, keys["admin"]["key"], keys["read"]["key"])
    except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
        check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
    finally:
        for k in keys.values():
            ci.ctl("api-key", "revoke", k["id"])
        code, out = ask(keys["read"]["key"], "/server")
        check("ends", code == 401 and "api-key" in str(out.get("hint")) and not {k["id"] for k in apikeys.listed(ctx)} & {k["id"] for k in keys.values()}, answer=(code, out))
        ci.away(ctx, APP)
        for v in volumes("production") + volumes("qa"):
            subprocess.run(["docker", "volume", "rm", v], capture_output=True, timeout=60)
    failed = [r["check"] for r in ci.RESULTS if not r["ok"]]
    print(f"the versioned API: {len(ci.RESULTS) - len(failed)} of {len(ci.RESULTS)} passed" + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(ci.RESULTS) < CHECKS else 0


if __name__ == "__main__":
    sys.exit(main())
