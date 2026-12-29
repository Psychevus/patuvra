#!/usr/bin/env python3
"""An app whose code lives on a Git server of one's own: from the address to the push that deploys (docs/repositories.md).

    sudo python3 tests/realistic/forge_e2e.py

What is real: a Gitea server (its own image, in a container beside the platform), a private repository on it, its deploy keys,
SSH with the host key and the app's key as `pctl repo connect` sets them up, builds in the build container, and the
releases that come of them. Nothing of GitHub takes part.

  unknown_host   the first `pctl repo connect` shows the server's fingerprints and trusts none of them
  wrong_host     nor another one's fingerprint
  key_to_add     with the right one it makes the app's key and says where that goes
  readable       with the key added (read only) the branches are listed
  in_bridge      the same in Bridge, whose own user makes that key and reads with it; root reads with it too
  first_push     the branch is built here and deployed; the status names the repository and what runs
  next_push      a push is a new release; the one before it serves until then
  cut_off        also after a power cut in the middle of a fetch: git's lock files, half a pack and a file without its content
  broken_build   a push that does not build changes nothing, and the log says which step it was
  unhealthy      nor does one that never gets healthy: its image is not tried again by itself
  mended         the next good push goes live
  rewritten      the branch put back to the first commit (force): what it built then is taken, nothing is built again
  key_gone       the key taken off the repository: said as what to do, and the app serves on
  new_key        `pctl repo key --rotate` and the new one added: the push that waited goes live
  other_host_key the server shows another SSH key: nothing is fetched until a person compared it
  away           the server is gone: the app serves, and the run is over in time
  forgotten      `pctl repo forget-key`: the key is gone from here
  source_gone    the app taken out of Git: the copy of its repository goes with it

The app, the Gitea container and the build setting are taken away or put back at the end. One line of JSON per check; exit 1 on
any failure."""
from __future__ import annotations

import argparse
import base64
import contextlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import compose_import_e2e as ci  # noqa: E402
import gittrust  # noqa: E402
import pctl  # noqa: E402

APP, HOST, NAME, CHECKS = "forgeapp", "git.forge.test", "forge-e2e", 18
IMAGE = "docker.io/gitea/gitea@sha256:1c17ecaead42eb3b5391553d8708103a4beb0e86edf5b9ebc1eb269c318845f2"      # 1-rootless
USER, WORD = "acme", "a-long-word-for-the-test"
CONF, HOSTS, MARK = Path("/etc/paas/platform.toml"), Path("/etc/hosts"), "# forge_e2e.py"
check, ctl = ci.check, ci.ctl


def sh(*args: str, cwd: Path | None = None, timeout: int = 300, env: dict | None = None) -> str:
    r = subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout, env={**os.environ, **(env or {})})
    if r.returncode:
        raise RuntimeError(f"{args[0]} {args[1] if len(args) > 1 else ''}: {(r.stderr or r.stdout).strip()[-400:]}")
    return r.stdout


def free_ports(n: int) -> list[int]:
    held = [socket.create_server(("127.0.0.1", 0)) for _ in range(n)]
    ports = [s.getsockname()[1] for s in held]
    for s in held:
        s.close()
    return ports


class Forge:
    """The Git server: its container, and its API as the owner of the repositories there."""

    def __init__(self):
        sh("docker", "pull", "-q", IMAGE, timeout=900)
        self.web, self.ssh = free_ports(2)
        sh("docker", "run", "-d", "--name", NAME, "-p", f"127.0.0.1:{self.web}:3000", "-p", f"127.0.0.1:{self.ssh}:2222", *sum((["-e", f"GITEA__{k}"] for k in (
            "security__INSTALL_LOCK=true", "database__DB_TYPE=sqlite3", f"server__SSH_DOMAIN={HOST}", "log__LEVEL=Warn",
            "service__DISABLE_REGISTRATION=true")), []), IMAGE)
        self.up()
        sh("docker", "exec", NAME, "gitea", "admin", "user", "create", "--username", USER, "--password", WORD, "--email", "acme@example.com",
           "--admin", "--must-change-password=false")

    def up(self) -> None:
        end = time.time() + 120
        while time.time() < end:
            with contextlib.suppress(OSError):
                with urllib.request.urlopen(f"http://127.0.0.1:{self.web}/api/healthz", timeout=5) as a:
                    if a.status == 200 and sh("ssh-keyscan", "-T", "5", "-p", str(self.ssh), "127.0.0.1").strip():
                        return
            time.sleep(1)
        raise RuntimeError("Gitea did not come up: " + sh("docker", "logs", "--tail", "20", NAME))

    def api(self, path: str, body: dict | None = None, method: str | None = None):
        r = urllib.request.Request(f"http://127.0.0.1:{self.web}/api/v1{path}", method=method, data=None if body is None else json.dumps(body).encode(),
                                   headers={"Content-Type": "application/json", "Authorization": "Basic " + base64.b64encode(f"{USER}:{WORD}".encode()).decode()})
        with urllib.request.urlopen(r, timeout=30) as a:
            raw = a.read()
        return json.loads(raw) if raw else None

    def fingerprints(self) -> list[str]:
        """The server's own SSH keys, as whoever runs it reads them out."""
        return sorted(set(re.findall(r"SHA256:[A-Za-z0-9+/]{43}", sh("sh", "-c", f"ssh-keyscan -p {self.ssh} 127.0.0.1 2>/dev/null | ssh-keygen -lf -"))))

    def another_host_key(self) -> None:
        sh("docker", "exec", NAME, "sh", "-c", 'find /var/lib/gitea/ssh -name "gitea.*" -type f -exec mv {} {}.was ";"')
        sh("docker", "restart", NAME)
        self.up()


class Repo:
    """One private repository there, and its owner's own clone in the folder `src`."""

    def __init__(self, forge: Forge, d: Path, name: str = "shop"):
        self.forge, self.name, self.src = forge, name, d / name
        self.address = f"ssh://git@{HOST}:{forge.ssh}/{USER}/{name}.git"
        forge.api("/user/repos", {"name": name, "private": True})
        self.src.mkdir()
        for args in (("init", "-q", "-b", "main"), ("config", "user.name", "Acme"), ("config", "user.email", "acme@example.com")):
            sh("git", *args, cwd=self.src)

    def let_in(self, key: str) -> None:
        self.forge.api(f"/repos/{USER}/{self.name}/keys", {"title": f"this server {time.time()}", "key": key, "read_only": True})

    def shut_out(self) -> None:
        for k in self.forge.api(f"/repos/{USER}/{self.name}/keys"):
            self.forge.api(f"/repos/{USER}/{self.name}/keys/{k['id']}", method="DELETE")

    def push(self, said: str, *flags: str, files: dict[str, str] | None = None) -> str:
        """What a developer does: change, commit, push. {path: text}"""
        for f, text in (files or {}).items():
            (self.src / f).parent.mkdir(parents=True, exist_ok=True)
            (self.src / f).write_text(text)
        sh("git", "add", "-A", cwd=self.src)
        sh("git", "commit", "-q", "--allow-empty", "-m", said, cwd=self.src)
        return self.send(*flags)

    def send(self, *flags: str) -> str:
        sh("git", "push", "-q", *flags, f"http://{USER}:{WORD}@127.0.0.1:{self.forge.web}/{USER}/{self.name}.git", "HEAD:main", cwd=self.src)
        return sh("git", "rev-parse", "HEAD", cwd=self.src).strip()


def dockerfile(version: str, health: str = "0", also: str = "") -> dict[str, str]:
    """The app's Dockerfile, with the version that it answers with."""
    text = (ROOT / "poc" / "testapp" / "Dockerfile").read_text()
    return {"Dockerfile": text.replace("ARG APP_VERSION=dev", f"ARG APP_VERSION={version}").replace("ARG FAIL_HEALTH=0", f"ARG FAIL_HEALTH={health}") + also}


def record(app: str = APP) -> dict:
    st = json.loads(sh("pctl", "--json", "autodeploy", "status"))
    return next((a for a in st["apps"] if a["app"] == app), {})


def until(commit: str, states: tuple = ("live", "failed", "build-failed"), seconds: int = 420, app: str = APP) -> dict:
    """autodeploy's own runs, as its timer makes them, until this commit has got somewhere."""
    end, rec = time.time() + seconds, {}
    while time.time() < end:
        ctl("autodeploy", "run", app)
        rec = record(app)
        if rec.get("commit") == commit and rec.get("state") in states:
            return rec
        time.sleep(2)
    return rec


def version(ctx) -> str | None:
    with contextlib.suppress(OSError, ValueError, pctl.PctlError):
        code, text = ci.page(ctx, APP, "/")
        return json.loads(text).get("version") if code == 200 else None
    return None


def builds() -> int:
    f = Path("/var/lib/paas-build/records") / f"{APP}.json"
    return len(json.loads(f.read_text())) if f.exists() else 0


def connecting(repo: Repo) -> None:
    rc, said = ctl("repo", "connect", APP, repo.address)
    theirs = set(repo.forge.fingerprints())
    shown = set(re.findall(r"^  \S+ +(SHA256:\S+)", said, re.M))
    check("unknown_host", rc == 1 and bool(theirs) and shown == theirs and "does not know" in said, rc=rc, said=said[-900:], theirs=sorted(theirs))
    rc, said = ctl("repo", "connect", APP, repo.address, "--fingerprint", "SHA256:" + "A" * 43)
    check("wrong_host", rc == 1 and "not trusted" in said and "Traceback" not in said, rc=rc, said=said[-900:])
    rc, said = ctl("repo", "connect", APP, repo.address, "--fingerprint", sorted(theirs)[0])
    key = next((ln.strip() for ln in said.splitlines() if ln.strip().startswith("ssh-ed25519 ")), "")
    check("key_to_add", rc == 1 and bool(key) and "does not accept this server's deploy key yet" in said and "Settings > Deploy Keys" in said,
          rc=rc, said=said[-900:])
    repo.let_in(key)
    rc, said = ctl("repo", "connect", APP, repo.address)
    check("readable", rc == 0 and "default branch main" in said and f'repo = "{repo.address}"' in said, rc=rc, said=said[-900:])


def in_bridge(ctx, repo: Repo) -> None:
    ask, app = ci.asking(ctx), f"{APP}-b"
    first = ask("/api/repo/connect", {"app": app, "url": repo.address})
    repo.let_in(str((first[1].get("key") or {}).get("public_key")))
    then = ask("/api/repo/connect", {"app": app, "url": repo.address})
    rc, said = ctl("repo", "connect", app, repo.address)
    check("in_bridge", first[1].get("state") == "key" and then[1].get("state") == "ok" and rc == 0 and "default branch main" in said,
          first=first, then=then, root=said[-600:])
    ctl("repo", "forget-key", app)


def app_files(ctx, repo: Repo) -> None:
    def write(state: Path) -> None:
        to = state / "apps" / APP
        shutil.copytree(ROOT / "examples" / "state" / "apps" / "other", to)
        f = to / "compose.yaml"
        f.write_text(f.read_text().replace("__IMAGE__", f"127.0.0.1:5000/{APP}@sha256:{'0' * 64}"))
        f = to / "paas.toml"
        f.write_text(f.read_text().replace('name = "other"', f'name = "{APP}"').replace("other.poc.test", f"{APP}.{ctx.p['domain']}")
                     + f'\n[autodeploy]\nrepo = "{repo.address}"\nbranch = "main"\nbuild = "server"\n')
    ci.commit(ctx, f"{APP}: from {HOST}", write)
    ctl("reconcile")


def cut_off(ctx, commit: str) -> Path:
    """The copy of the app's repository that root fetches into, as a power cut in the middle of a fetch leaves it."""
    copy = gittrust.src_cache(ctx, APP)
    for name in ("shallow.lock", "refs/build/main.lock"):
        (copy / name).parent.mkdir(parents=True, exist_ok=True)
        (copy / name).write_text("")
    (copy / "objects" / "pack" / "tmp_pack_cutoff").write_bytes(b"PACK" * 100000)
    blob = sh("git", "-C", str(copy), "rev-parse", f"{commit}:server.py").strip()
    f = copy / "objects" / blob[:2] / blob[2:]
    f.chmod(0o600)                                       # FileNotFoundError: git keeps it in a pack, and this test looks at nothing
    f.write_bytes(b"")
    return copy


def pushes(ctx, repo: Repo, first: str) -> None:
    rec = until(first)
    st = ctl("autodeploy", "status")[1]
    check("first_push", rec.get("state") == "live" and version(ctx) == "one" and f"{HOST}/{USER}/shop" in st, status=rec, version=version(ctx), said=st[-900:])
    copy = cut_off(ctx, first)
    c = repo.push("two", files=dockerfile("two"))
    before = version(ctx)
    rec = until(c)
    check("next_push", rec.get("state") == "live" and (before, version(ctx)) == ("one", "two"), status=rec, version=(before, version(ctx)))
    left = sorted(str(f.relative_to(copy)) for f in copy.rglob("*") if f.name.endswith(".lock") or f.name.startswith("tmp_pack"))
    said = [e for e in json.loads(sh("pctl", "--json", "events", "-n", "400")) if e["event"] == "autodeploy.cache_remade" and e.get("app") == APP]
    check("cut_off", rec.get("commit") == c and not left and len(said) == 1, left=left, said=said[-3:])

    c = repo.push("it does not build", files=dockerfile("three", also="RUN echo this-step-breaks && false\n"))
    rec = until(c)
    log = ctl("build", "log", APP)[1]
    check("broken_build", rec.get("state") == "build-failed" and version(ctx) == "two" and "this-step-breaks" in log, status=rec, version=version(ctx), log=log[-600:])
    c = repo.push("it never gets healthy", files=dockerfile("four", health="1"))
    rec = until(c)
    n = builds()
    ctl("autodeploy", "run", APP)
    ctl("reconcile")
    check("unhealthy", rec.get("state") == "failed" and version(ctx) == "two" and builds() == n and record().get("state") == "failed",
          status=rec, version=version(ctx), builds=(n, builds()), now=record())
    c = repo.push("it is well again", files=dockerfile("five"))
    rec = until(c)
    check("mended", rec.get("state") == "live" and version(ctx) == "five", status=rec, version=version(ctx))
    n = builds()
    sh("git", "reset", "-q", "--hard", first, cwd=repo.src)
    rec = until(repo.send("--force"))
    check("rewritten", rec.get("state") == "live" and version(ctx) == "one" and builds() == n, status=rec, version=version(ctx), builds=(n, builds()))


def keys(ctx, repo: Repo) -> None:
    def serves(want: str, words: str) -> tuple[bool, str]:
        said = ctl("autodeploy", "run", APP)[1] + ctl("autodeploy", "status")[1]
        return words in said and "Traceback" not in said and version(ctx) == want, said[-900:]
    repo.shut_out()
    c = repo.push("while the key is gone", files=dockerfile("six"))
    ok, said = serves("one", "does not accept this server's deploy key")
    rc, asked = ctl("repo", "check", APP)
    check("key_gone", ok and rc == 1 and "deploy key" in asked, said=said, check=asked[-400:], version=version(ctx))
    was = (Path("/etc/paas/keys/deploy") / f"{APP}.pub").read_text()
    rc, said = ctl("repo", "key", APP, "--rotate")
    key = next(ln for ln in said.splitlines() if ln.startswith("ssh-ed25519 "))
    repo.let_in(key)
    rec = until(c)
    check("new_key", rc == 0 and key.strip() != was.strip() and rec.get("state") == "live" and version(ctx) == "six", status=rec, version=version(ctx))

    repo.forge.another_host_key()
    c = repo.push("under another host key", files=dockerfile("seven"))
    ok, said = serves("six", "SSH key is not the one this server trusts")
    fp = repo.forge.fingerprints()[0]
    trusted = ctl("repo", "trust", HOST, "--port", str(repo.forge.ssh), "--fingerprint", fp)
    rec = until(c)
    check("other_host_key", ok and trusted[0] == 0 and rec.get("state") == "live" and version(ctx) == "seven", said=said, trusted=trusted, status=rec,
          version=version(ctx))
    sh("docker", "stop", "-t", "5", NAME)
    begun = time.monotonic()
    ok, said = serves("seven", "did not answer")
    took = round(time.monotonic() - begun, 1)
    check("away", ok and took < 60, said=said, took=took)
    rc, said = ctl("repo", "forget-key", APP)
    left = [f.name for f in Path("/etc/paas/keys/deploy").glob(f"{APP}*") if not f.name.startswith(f"{APP}-b")]
    check("forgotten", rc == 0 and not left and "remove it from the repository too" in said, said=said, left=left)


def builds_here() -> str | None:
    """Builds on this server, in a container (a guest has no KVM). The settings as they were, when this turned them on."""
    was = CONF.read_text()
    if re.search(r'^build_isolation *= *"container"', was, re.M):
        return None
    more = 'build_isolation = "container"\nbuild_container_memory_mb = 1024\nbuild_memory_reserve_mb = 256\n'
    kept = re.sub(r"^build_(isolation|container_memory_mb|memory_reserve_mb) *=.*\n", "", was, flags=re.M)
    CONF.write_text(kept.replace("[platform]\n", "[platform]\n" + more, 1))
    rc, said = ctl("build", "setup")
    if rc:
        raise RuntimeError(f"pctl build setup: {said[-600:]}")
    return was


def away(ctx, conf: str | None) -> None:
    if (ctx.repo / "apps" / APP).exists():
        ci.commit(ctx, "the test's app goes", lambda repo: shutil.rmtree(repo / "apps" / APP))
        ctl("reconcile")
        ctl("destroy", APP, "production", "--purge-volumes", "--yes")
        ctl("autodeploy", "run")
        left = [f.name for f in gittrust.src_cache(ctx, APP).parent.glob(f"{APP}.*")]
        check("source_gone", not left, left=left)
    for app in (APP, f"{APP}-b"):
        ctl("repo", "forget-key", app)
    put_back(conf)


def prepared() -> str | None:
    """The Git server's name leads here, and builds run in a container; what put_back wants to know."""
    HOSTS.write_text(HOSTS.read_text().rstrip("\n") + f"\n127.0.0.1 {HOST} {MARK}\n")
    return builds_here()


def put_back(conf: str | None) -> None:
    subprocess.run(["docker", "rm", "-f", "-v", NAME], capture_output=True, timeout=120)
    HOSTS.write_text("".join(ln for ln in HOSTS.read_text().splitlines(True) if MARK not in ln))
    if conf is not None:
        CONF.write_text(conf)
        ctl("build", "setup")


def main() -> int:
    argparse.ArgumentParser(description=__doc__.splitlines()[0]).parse_args()
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    os.umask(0o022)
    ctx, conf = pctl.Ctx(), None
    try:
        with tempfile.TemporaryDirectory(prefix="forge-") as d:
            conf = prepared()
            repo = Repo(Forge(), Path(d))
            shutil.copytree(ROOT / "poc" / "testapp", repo.src, ignore=shutil.ignore_patterns("__pycache__"), dirs_exist_ok=True)
            first = repo.push("one", files=dockerfile("one"))
            connecting(repo)
            in_bridge(ctx, repo)
            app_files(ctx, repo)
            pushes(ctx, repo, first)
            keys(ctx, repo)
    except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
        check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
    finally:
        away(ctx, conf)
    failed = [r["check"] for r in ci.RESULTS if not r["ok"]]
    print(f"an app on a Git server of one's own: {len(ci.RESULTS) - len(failed)} of {len(ci.RESULTS)} passed"
          + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(ci.RESULTS) < CHECKS else 0


if __name__ == "__main__":
    sys.exit(main())
