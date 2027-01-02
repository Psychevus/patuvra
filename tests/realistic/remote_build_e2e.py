#!/usr/bin/env python3
"""Builds on another machine, between two real servers (docs/remote-builds.md, R15-68).

    sudo python3 tests/realistic/remote_build_e2e.py --builder ADDRESS --login KEYFILE [--from ADDRESS]

Run it on the server with the apps. ADDRESS is a second server with the same version installed that can build (KVM, or build_isolation =
"container"); KEYFILE logs in there as root, for what its owner types and for looking at it. The app's repository is on this server, behind SSH.

  paired       the first call only says what to do; the other machine prepares itself and prints its host key; a wrong fingerprint changes nothing, the
               right one gives it the builds
  one_command  the key of the link starts no shell there and opens no tunnel
  built        a push is built there, comes back into this server's registry and is served; the record names the machine
  variables    the next build has the browser-visible variables of the release that runs, and no log shows their values
  isolated     from inside a build step neither server and no metadata address answers (from the build machine itself they do)
  relieved     nothing of a build ran or stayed here; there only the app's cache stayed, no source and no image
  failing      a build that fails there is a failed build here, with the reason from its log
  stopped      `pctl build stop` here ends the build there
  lost         the link is cut during a build: that machine stops the build by itself, and the push is built again
  busy         that machine builds something else: the push waits and says so, and goes live afterwards
  shut_out     the other machine takes the permission back: the push waits and says so; allowed again, it goes live
  home         `--off`: builds run here again, or say what this server lacks for it

One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import traceback
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import builder as bd  # noqa: E402
import compose_import_e2e as ci  # noqa: E402
import pctl  # noqa: E402

CHECKS, APP = 12, "rbuilde2e"
USER, HOME = "rbuildgit", Path("/srv/rbuild-e2e")
SRC, KEY, SSH_CONF = Path("/root/rbuild-e2e"), Path("/root/.ssh/rbuild-e2e"), Path("/root/.ssh/config")
MARK, RUN = "# rbuild-e2e", os.urandom(6).hex()
VALUE = "https://api.example.test/of-the-build"
COMPOSE = f"""services:
  web:
    image: {bd.LOCAL_REGISTRY}/{APP}@sha256:{'0' * 64}
    user: "10001:10001"
    read_only: true
    tmpfs: ["/tmp:size=1m"]
    healthcheck:
      test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/"]
      interval: 10s
      start_interval: 1s
      start_period: 5s
      timeout: 3s
      retries: 3
"""
ctl = ci.ctl
ARGS = argparse.Namespace()


def check(name: str, ok, **what) -> None:
    ci.RESULTS.append({"check": name, "ok": bool(ok), **what})
    print(json.dumps(ci.RESULTS[-1]), flush=True)


def sh(*cmd: str, ok: bool = True, timeout: int = 300, **kw) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)
    if ok and r.returncode:
        raise RuntimeError(f"{' '.join(cmd[:4])}: {(r.stderr or r.stdout).strip()[-400:]}")
    return r.stdout.strip()


def there(script: str, ok: bool = True) -> str:
    """As the owner of the other machine."""
    return sh("ssh", "-i", ARGS.login, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "LogLevel=ERROR", f"root@{ARGS.builder}", script, ok=ok)


def within(seconds: float, what):
    end = time.time() + seconds
    while time.time() < end:
        if got := what():
            return got
        time.sleep(0.5)
    return None


def page(path: str = "/") -> str:
    try:
        req = urllib.request.Request(f"http://127.0.0.1:8080{path}", headers={"Host": ARGS.host})
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.read().decode().strip()
    except OSError:
        return ""


def row() -> dict:
    return next((a for a in json.loads(sh("pctl", "--json", "build", "status"))["apps"] if a["app"] == APP), {})


def waits() -> str:
    q = row().get("queued") or {}
    return "" if q.get("started") else str(q.get("note") or "")


def comes_to_wait(seconds: int = 60) -> str:
    """The same, asked for again and again: the timer's own run may be at work when the first request comes."""
    def look() -> str:
        if not (why := waits()):
            ctl("autodeploy", "run", APP)
        return why
    return within(seconds, look) or ""


def building_there() -> bool:
    return bool(there(f"docker ps -q --filter name=^{bd.CTR}$; systemctl is-active -q {bd.UNIT} && echo vm", ok=False))


# ------------------------------------------------------------------------------------------------------------- the app and its repository
def repository() -> None:
    sh("useradd", "--system", "--create-home", "--home-dir", str(HOME), "--shell", "/usr/bin/git-shell", USER)
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "rbuild-e2e", "-f", str(KEY))
    d = HOME / ".ssh"
    d.mkdir(mode=0o700)
    (d / "authorized_keys").write_text("restrict " + KEY.with_suffix(".pub").read_text())
    sh("git", "init", "-q", "--bare", "-b", "main", str(HOME / "Acme/app.git"))
    sh("chown", "-R", f"{USER}:", str(HOME))
    had = SSH_CONF.read_text() if SSH_CONF.exists() else ""
    SSH_CONF.write_text(had + "\n".join(["", f"Host github-rbuild {MARK}", *(f"  {x} {MARK}" for x in (
        "HostName 127.0.0.1", f"User {USER}", f"IdentityFile {KEY}", "IdentitiesOnly yes", "StrictHostKeyChecking accept-new"))]) + "\n")
    SSH_CONF.chmod(0o600)
    SRC.mkdir()
    sh("git", "init", "-q", "-b", "main", cwd=SRC)
    for k, v in (("user.name", "Test"), ("user.email", "test@example.invalid"), ("commit.gpgsign", "false")):
        sh("git", "config", k, v, cwd=SRC)
    sh("git", "remote", "add", "origin", "github-rbuild:Acme/app.git", cwd=SRC)


def push(version: str, step: str = "true") -> str:
    """A commit whose page says `version` and whose build runs `step`; its id."""
    (SRC / "www").mkdir(exist_ok=True)
    (SRC / "www/index.html").write_text(version + "\n")
    (SRC / "www/run").write_text(f"{RUN}\n")                  # an image of an earlier run has the same tree otherwise, and is used again
    (SRC / "Dockerfile").write_text(
        f"FROM {bd.PROBE_IMAGE}\nARG REVISION\nCOPY www /www\nRUN --mount=type=secret,id=buildenv set -a; . /run/secrets/buildenv; echo \"$NEXT_PUBLIC_API\" > /www/api\n"
        f"RUN {step}\nUSER 10001:10001\nEXPOSE 8080\nCMD [\"httpd\", \"-f\", \"-p\", \"8080\", \"-h\", \"/www\"]\n")
    sh("git", "add", "-A", cwd=SRC)
    sh("git", "commit", "-q", "-m", version, cwd=SRC)
    sh("git", "push", "-q", "origin", "main", cwd=SRC)
    ctl("autodeploy", "run", APP)                            # as the timer does every minute
    return sh("git", "rev-parse", "HEAD", cwd=SRC)


def live(version: str, seconds: int = 240) -> bool:
    def look() -> bool:
        if page() == version:
            return True
        ctl("autodeploy", "run", APP)
        return False
    return bool(within(seconds, look))


def app(ctx) -> None:
    def write(repo: Path) -> None:
        d = repo / "apps" / APP
        d.mkdir(parents=True)
        (d / "compose.yaml").write_text(COMPOSE)
        (d / "paas.toml").write_text(
            f'name = "{APP}"\nroute_service = "web"\nport = 8080\nhealth_path = "/"\n\n[defaults]\nmemory = "32m"\ncpus = 0.5\npids = 64\n\n[env.production]\nhosts = ["{ARGS.host}"]\n\n'
            f'[migration]\nkind = "none"\n\n[autodeploy]\nrepo = "github-rbuild:Acme/app.git"\nbranch = "main"\nbuild = "server"\nbuild_env = true\n')
    ci.commit(ctx, f"{APP}: built from its repository", write)
    subprocess.run(["pctl", "secrets", "set", APP, "production", "NEXT_PUBLIC_API"], input=VALUE, text=True, capture_output=True, timeout=120, check=True)
    ctl("reconcile")


# ------------------------------------------------------------------------------------------------------------- the checks
def paired(ctx) -> None:
    first = json.loads(sh("pctl", "--json", "build", "remote", ARGS.builder))
    at_home = json.loads(sh("pctl", "--json", "build", "status"))["on"] is None
    said = json.loads(there(first["on_the_other"].replace("sudo pctl", "pctl --json").replace(first["on_the_other"].split("--from ")[1], ARGS.source)))
    fp = said["host_key_fingerprint"]
    rc, wrong = ctl("build", "remote", ARGS.builder, "--fingerprint", "SHA256:" + "A" * 43)
    unchanged = json.loads(sh("pctl", "--json", "build", "status"))["on"] is None
    used = json.loads(sh("pctl", "--json", "build", "remote", ARGS.builder, "--fingerprint", fp))
    now = json.loads(sh("pctl", "--json", "build", "remote"))
    check("paired", first["state"] == "not used yet" and at_home and rc != 0 and "another machine" in wrong and unchanged and used["state"] == "used" and now["state"] == "answers" and fp == first["fingerprint"],
          isolation=used["isolation"], memory_mb=used["memory_mb"], wrong=wrong[-160:])


def one_command() -> None:
    link = ["ssh", "-F", "/dev/null", "-i", "/etc/paas/keys/build/id_ed25519", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile=/etc/paas/keys/build/known_hosts"]
    shell = subprocess.run([*link, f"root@{ARGS.builder}", "id"], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    tunnel = subprocess.run([*link, "-W", "127.0.0.1:5000", f"root@{ARGS.builder}"], capture_output=True, text=True, timeout=60, input="GET /v2/ HTTP/1.0\r\n\r\n")
    check("one_command", "uid=" not in shell.stdout + shell.stderr and '"refused"' in shell.stdout and "HTTP/" not in tunnel.stdout and "prohibited" in tunnel.stderr,
          shell=shell.stdout.strip()[:160], tunnel=tunnel.stderr.strip()[-120:])


def built() -> None:
    t = time.time()
    commit = push("one")
    ok = live("one")
    last = row().get("last") or {}
    log = sh("pctl", "build", "log", APP)
    check("built", ok and last.get("sha") == commit and last.get("on") == ARGS.builder and last.get("isolation") in ("vm", "container")
          and f"on {ARGS.builder}" in log, seconds=round(time.time() - t, 1), steps=last.get("steps"), isolation=last.get("isolation"), size=last.get("size"))


def isolated() -> None:
    places = [(ARGS.builder, 22), (ARGS.source, 22), ("169.254.169.254", 80)]
    open_from_there = [h for h, p in places[:2] if there(f"timeout 5 bash -c 'echo > /dev/tcp/{h}/{p}' && echo open", ok=False) == "open"]
    probe = "; ".join(f"(sleep 1 | timeout 4 nc {h} {p} >/dev/null 2>&1 && echo REACHED-{h}) || echo shut-{h}" for h, p in places)
    push("two", f"{probe}; true")
    ok = live("two")
    log = sh("pctl", "build", "log", APP)
    said = [line.split(" ", 2)[-1] for line in log.splitlines() if line.startswith("#") and ("REACHED-" in line or "shut-" in line) and "nc " not in line]
    check("variables", ok and page("/api") == VALUE and "build variables: NEXT_PUBLIC_API" in log and VALUE not in log)
    check("isolated", ok and len(open_from_there) == 2 and all(any(x == f"shut-{h}" for x in said) for h, _ in places) and not any("REACHED" in x for x in said), said=said, control=open_from_there)


def relieved() -> None:
    here = [x for x in sh("docker", "volume", "ls", "-q").splitlines() if x.startswith("paas-build-cache-")]
    kept = there("docker volume ls -q | grep ^paas-build-cache- ; ls /var/lib/paas-build/cache 2>/dev/null", ok=False).split()
    left = there("ls /var/lib/paas-build/tmp; docker images -q --filter reference='*rbuilde2e*'; docker images -q --filter reference='*/*rbuilde2e*'", ok=False)
    check("relieved", not here and not Path("/var/lib/paas-build/cache").exists() and any(APP in x for x in kept) and not left, there=[x for x in kept if APP in x], left=left)


def failing() -> None:
    commit = push("three", "echo 'the test fails on purpose' >&2 && exit 7")
    got = within(240, lambda: (r := row().get("last") or {}).get("sha") == commit and r)
    check("failing", bool(got) and got["state"] == "failed" and "exit code: 7" in got["detail"] and page() == "two" and "the test fails on purpose" in sh("pctl", "build", "log", APP), detail=(got or {}).get("detail"))


def stopped() -> None:
    commit = push("four", "sleep 100")
    began = within(120, building_there)
    ctl("build", "stop")
    ended = within(30, lambda: not building_there())
    got = within(60, lambda: (r := row().get("last") or {}).get("sha") == commit and r)
    check("stopped", bool(began and ended and got) and got["state"] == "failed" and "pctl build stop" in got["detail"], detail=(got or {}).get("detail"))


def lost(ctx) -> None:
    push("five", "[ -e /www/go ] || sleep 40")
    began = within(120, building_there)
    t = time.time()
    os.kill(int((bd.Paths(ctx).root / bd.buildaway.LINK).read_text()), 9)
    ended = within(30, lambda: not building_there())
    took = round(time.time() - t, 1)
    why = within(20, waits) or ""
    ok = live("five", 300)
    check("lost", bool(began and ended) and "lost while it built" in why and ok, stopped_there_after=took, why=why)


def busy() -> None:
    there("nohup flock /var/lib/paas-build/worker.lock sleep 25 > /dev/null 2>&1 < /dev/null &")
    time.sleep(1)
    push("six")
    why = comes_to_wait(20)
    check("busy", "another build runs there" in why and live("six"), why=why)


def shut_out() -> None:
    there("pctl build accept --off")
    push("seven")
    why = comes_to_wait()
    still = page()
    pub = Path("/etc/paas/keys/build/id_ed25519.pub").read_text().strip()
    there(f"pctl build accept --key '{pub}' --from {ARGS.source}")
    check("shut_out", "does not answer" in why and "ermission denied" in why and still == "six" and live("seven"), why=why)


def home(ctx) -> None:
    ctl("build", "remote", "--off")
    st = json.loads(sh("pctl", "--json", "build", "status"))
    ci.commit(ctx, f"{APP} goes", lambda repo: shutil.rmtree(repo / "apps" / APP, ignore_errors=True))
    ctl("reconcile")
    check("home", st["on"] is None and bd.elsewhere(ctx) is None, isolation=st["isolation"])


def away(ctx) -> None:
    if (ctx.repo / "apps" / APP).exists():
        ci.commit(ctx, f"{APP} goes", lambda repo: shutil.rmtree(repo / "apps" / APP, ignore_errors=True))
    ctl("reconcile")
    ctl("destroy", APP, "production", "--purge-volumes", "--yes")
    ctl("build", "remote", "--off")
    there("pctl build accept --off", ok=False)
    if SSH_CONF.exists():
        SSH_CONF.write_text("".join(x + "\n" for x in SSH_CONF.read_text().splitlines() if MARK not in x))
    shutil.rmtree(SRC, ignore_errors=True)
    for f in (KEY, KEY.with_suffix(".pub")):
        f.unlink(missing_ok=True)
    sh("userdel", "--remove", USER, ok=False)


def main() -> int:
    a = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    a.add_argument("--builder", required=True, help="the other server's address")
    a.add_argument("--login", required=True, help="a private key that logs in there as root")
    a.add_argument("--from", dest="source", help="the address this server comes from (default: the one of its route there)")
    a.parse_args(namespace=ARGS)
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    os.umask(0o022)
    ctx = pctl.Ctx()
    if bd.elsewhere(ctx):
        print("the builds of this server run on another machine already: run this on one where they do not", file=sys.stderr)
        return 2
    ARGS.source = ARGS.source or sh("ip", "-o", "route", "get", ARGS.builder).split(" src ")[1].split()[0]
    ARGS.host = f"{APP}.{ctx.p['domain']}"
    try:
        repository()
        paired(ctx)
        one_command()
        app(ctx)
        for f in (built, isolated, relieved, failing, stopped):
            f()
        lost(ctx)
        busy()
        shut_out()
        home(ctx)
    except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
        check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
    finally:
        away(ctx)
    failed = [r["check"] for r in ci.RESULTS if not r["ok"]]
    print(f"builds on another machine: {len(ci.RESULTS) - len(failed)} of {len(ci.RESULTS)} passed" + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(ci.RESULTS) < CHECKS else 0


if __name__ == "__main__":
    sys.exit(main())
