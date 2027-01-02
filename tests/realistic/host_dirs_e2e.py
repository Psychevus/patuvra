#!/usr/bin/env python3
"""A directory of this server inside an app, and an app that cannot be started again (docs/host-directories.md, R14-114, R14-115).

    sudo python3 tests/realistic/host_dirs_e2e.py

An app of its own with two environments shares one directory: `production` writes, `reader` reads. Its image is a copy of the
one a running app of this server uses, under a name of its own in this server's registry. Everything is taken away at the end.

  not_granted   Git alone gets no directory: the release is refused, and the answer names the line that is missing
  whose         granted, but root's: the app is live, and the doctor names the user and the command
  written       after that command the app writes, the file is on this server, and the doctor is content
  own_tmp       its compose.yaml mounts /tmp itself, beside a read-only root, as most do: it is writable, and holds 64 MB
  shared        the other environment reads it and cannot write
  in_backup     the directory is among what the nightly backup takes
  taken_away    the grant is taken back and the container goes away: it is not started, and after two passes of the watchdog
                the owner is told and the doctor says so with the reason
  given_back    with the grant it comes back by itself, with its files, and the doctor is content
  image_gone    the container and its image are removed: it comes back by itself
  no_way_back   its image is nowhere: a start that failed is not reported as done, and the doctor says what is missing

One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import backuprun  # noqa: E402
import compose_import_e2e as ci  # noqa: E402
import pctl  # noqa: E402

APP, CHECKS = "shelfapp", 10
CONF, DIR, REPO = Path("/etc/paas/platform.toml"), Path("/srv/shelf-e2e"), "127.0.0.1:5000/shelf-e2e"
BEGAN = pctl.iso()
check, ctl = ci.check, ci.ctl


def docker(*args: str, ok: bool = True) -> str:
    r = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=300)
    if ok and r.returncode:
        raise RuntimeError(f"docker {args[0]}: {r.stderr.strip()[-300:]}")
    return (r.stdout + ("" if ok else r.stderr)).strip()


def container(env: str) -> str:
    got = docker("ps", "-q", "--filter", f"label=paas.app={APP}", "--filter", f"label=paas.env={env}").split()
    return got[0] if got else ""


def inside(env: str, words: str) -> tuple[int, str]:
    r = subprocess.run(["docker", "exec", container(env), "sh", "-c", words], capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout + r.stderr


def doctor(env: str = "production") -> list[dict]:
    r = subprocess.run(["pctl", "--json", "doctor"], capture_output=True, text=True, timeout=300)
    got = json.loads(r.stdout)
    return [f for f in (got if isinstance(got, list) else got.get("findings") or []) if f.get("subject") == f"{APP}/{env}"]


def told(ctx, kind: str) -> list[dict]:
    return [e for e in pctl.read_events(ctx, 400) if e.get("event") == kind and e.get("app") == APP and e["ts"] >= BEGAN]


def an_image(ctx) -> tuple[str, dict]:
    """(this test's image by digest, the service of a running app it was taken from)."""
    for app, env in pctl.all_active(ctx):
        spec = pctl.stored_spec(ctx, app, env, ctx.active(app, env)["release"]) or {}
        svc = (spec.get("compose") or {}).get("services", {}).get((spec.get("meta") or {}).get("route_service")) or {}
        if str(svc.get("user") or "").split(":")[0].isdigit() and svc.get("healthcheck") and not spec["meta"].get("bindings"):
            c = docker("create", "--label", "paas.scratch=true", svc["image"])
            docker("commit", "--change", f"LABEL shelf-e2e={os.getpid()}", c, f"{REPO}:1")
            docker("rm", "-v", c)
            docker("push", "-q", f"{REPO}:1")
            digest = next(d for d in json.loads(docker("image", "inspect", "-f", "{{json .RepoDigests}}", f"{REPO}:1")) if d.startswith(REPO + "@"))
            docker("rmi", f"{REPO}:1", ok=False)
            return digest, {**svc, "port": spec["meta"]["port"], "path": spec["meta"]["health_path"]}
    raise RuntimeError("no app runs here whose image could be used")


def app_files(ctx, image: str, like: dict) -> None:
    def write(repo: Path) -> None:
        d = repo / "apps" / APP
        d.mkdir(parents=True)
        (d / "compose.yaml").write_text(json.dumps({"services": {"web": {
            "image": image, "user": "10001:10001", "tmpfs": ["/tmp"], "environment": like.get("environment") or {}, "healthcheck": like["healthcheck"]}}}))
        (d / "paas.toml").write_text(
            f'name = "{APP}"\nroute_service = "web"\nport = {like["port"]}\nhealth_path = "{like["path"]}"\n\n[defaults]\nmemory = "96m"\ncpus = 0.5\n\n'
            + "".join(f'[env.{e}]\nhosts = ["{APP}-{e}.{ctx.p["domain"]}"]\nhost_dirs = {{ shelf = "/srv/shelf" }}\n\n' for e in ("production", "reader"))
            + '[migration]\nkind = "none"\n')
    ci.commit(ctx, f"{APP}: a directory of this server", write)


def grant(conf: str, *who: str) -> None:
    CONF.write_text(conf.rstrip("\n") + (f'\n\n[host_dirs.shelf]\npath = "{DIR}"\ngrants = {json.dumps(list(who))}\n' if who else "\n"))


def giving(ctx, conf: str) -> None:
    rc, said = ctl("reconcile")
    check("not_granted", rc != 0 and f"{APP}/production" in said and "platform.toml [host_dirs.shelf]" in said and not ctx.active(APP, "production"),
          rc=rc, said=said[-900:])
    grant(conf, f"{APP}/production:rw", f"{APP}/reader:ro")
    rc, said = ctl("reconcile")
    uid = ctx.host_uid(10001)
    found = [f for f in doctor() if str(DIR) in f["title"]]
    check("whose", bool(ctx.active(APP, "production")) and len(found) == 1 and f"user {uid}" in found[0]["observations"][0]
          and found[0]["actions"][0]["command"] == f"chown {uid} {DIR}" and inside("production", "echo x > /srv/shelf/a")[0] != 0,
          rc=rc, said=said[-900:], found=found)
    subprocess.run(found[0]["actions"][0]["command"].split() if found else ["true"], check=True, timeout=30)
    wrote = inside("production", "echo from-the-app > /srv/shelf/a")
    check("written", wrote[0] == 0 and (DIR / "a").read_text() == "from-the-app\n" and not doctor(), wrote=wrote, found=doctor())
    rc, said = inside("production", "echo x > /tmp/a && cat /proc/mounts")
    at = [ln for ln in said.splitlines() if " /tmp " in ln]
    check("own_tmp", rc == 0 and len(at) == 1 and at[0].startswith("tmpfs ") and "size=65536k" in at[0] and inside("production", "echo x > /a")[0] != 0,
          rc=rc, said=at or said[-900:])
    read, write = inside("reader", "cat /srv/shelf/a"), inside("reader", "echo x > /srv/shelf/b")
    check("shared", read == (0, "from-the-app\n") and write[0] != 0 and "Read-only" in write[1] and not doctor("reader"), read=read, write=write)
    check("in_backup", str(DIR) in backuprun.paths(pctl, pctl.Ctx()), paths=backuprun.paths(pctl, pctl.Ctx()))


def passes(n: int) -> str:
    return "".join(ctl("watchdog")[1] for _ in range(n))


def down() -> list[dict]:
    return [f for f in doctor() if "cannot be started" in f["title"]]


def losing(ctx, conf: str, image: str) -> None:
    grant(conf, f"{APP}/reader:ro")
    docker("rm", "-f", container("production"))
    said, found, events = passes(3), down(), told(ctx, "watchdog.revive_refused")
    check("taken_away", not container("production") and "not revived" in said and len(events) == 1 and len(found) == 1
          and found[0]["severity"] == "critical" and "host_dirs.shelf" in " ".join(found[0]["observations"]), said=said[-900:], found=found, events=events)
    grant(conf, f"{APP}/production:rw", f"{APP}/reader:ro")
    said = passes(1)
    check("given_back", bool(container("production")) and inside("production", "cat /srv/shelf/a") == (0, "from-the-app\n") and not down(),
          said=said[-900:], found=down())

    def remove() -> str:
        for env in ("production", "reader"):
            docker("rm", "-f", container(env), ok=False)
        return docker("rmi", "-f", image, ok=False)
    gone = remove()
    said = passes(2)
    check("image_gone", bool(container("production")) and bool(container("reader")) and not down() and "Deleted" in gone, gone=gone, said=said[-900:])
    before = len(told(ctx, "watchdog.revived"))
    cut = CONF.read_text()
    with image_away():
        gone = remove()
        said = passes(3)
        found, failed = down(), told(ctx, "watchdog.revive_failed")
        check("no_way_back", not container("production") and "Deleted" in gone and [e["env"] for e in failed].count("production") == 1 and len(found) == 1
              and re.search("no such image|not found|connection refused", " ".join(found[0]["observations"]), re.I) is not None
              and len(told(ctx, "watchdog.revived")) == before and cut == CONF.read_text(), gone=gone, said=said[-900:], found=found, failed=failed)


class image_away:                                                   # noqa: N801 - reads as a word in `with`
    """The server's registry answers and has this test's image no more. (Stopped, it is started again by the watchdog itself, R14-217.)"""
    def __enter__(self) -> None:
        data = Path(docker("volume", "inspect", "-f", "{{.Mountpoint}}", "paas-registry"))
        self.at, self.kept = data / "docker/registry/v2/repositories" / REPO.partition("/")[2], data / "shelf-e2e.away"
        self.at.rename(self.kept)
        docker("restart", "paas-registry")                          # it remembers what it has shown

    def __exit__(self, *_: object) -> None:
        self.kept.rename(self.at)


def away(ctx, conf: str) -> None:
    if (ctx.repo / "apps" / APP).exists():
        ci.commit(ctx, "the test's app goes", lambda repo: shutil.rmtree(repo / "apps" / APP))
        ctl("reconcile")
        for env in ("production", "reader"):
            ctl("destroy", APP, env, "--purge-volumes", "--yes")
    CONF.write_text(conf)
    shutil.rmtree(DIR, ignore_errors=True)


def main() -> int:
    argparse.ArgumentParser(description=__doc__.splitlines()[0]).parse_args()
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    os.umask(0o022)
    ctx, conf = pctl.Ctx(), CONF.read_text()
    try:
        DIR.mkdir()
        image, like = an_image(ctx)
        app_files(ctx, image, like)
        giving(ctx, conf)
        subprocess.run(["systemctl", "stop", "paas-watchdog.timer", "paas-watchdog.service"], check=True, timeout=300)     # only our passes
        losing(ctx, conf, image)
    except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
        check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
    finally:
        subprocess.run(["systemctl", "start", "paas-watchdog.timer"], check=False, timeout=60)
        away(ctx, conf)
    failed = [r["check"] for r in ci.RESULTS if not r["ok"]]
    print(f"a directory of this server inside an app: {len(ci.RESULTS) - len(failed)} of {len(ci.RESULTS)} passed"
          + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(ci.RESULTS) < CHECKS else 0


if __name__ == "__main__":
    sys.exit(main())
