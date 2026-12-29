#!/usr/bin/env python3
"""Repositories with a Dockerfile of their own, launched on an installed server as Bridge's Launch does it (docs/onboarding.md).

    sudo python3 tests/realistic/own_image_e2e.py

Real images (about 120 MB): Python on Alpine, a site behind nginx, Debian without curl or wget, and one program on `scratch`. Up to
0.26 none of them became healthy: Launch asked each with a program that only recipes put into an image, and secrets came only as files
that no code looked for. Each repository is read, proposed, launched and asked through the edge; the apps are taken away at the end.

  told_first   an image without a shell: the proposal says which line its Dockerfile needs, and is quiet once the line is there
  live         each of the four is live from its proposal as it stands, and answers through the edge; two say their port only in their
               nginx configuration (80, as an ordinary user) and in their command
  variable     the secret arrives as the variable the code reads, and as a file
  changed      `pctl secrets set`: a value with quotes, spaces, a dollar and a backslash at its end arrives as it was typed
  health_said  a release that answers its health check with 400: `pctl explain` says so, and the old one serves on
  no_program   a health check whose program is not in the image is named as that

One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import compose_import_e2e as ci  # noqa: E402
import onboarding  # noqa: E402
import pctl  # noqa: E402

CHECKS, REPO = 6, "127.0.0.1:5000/own-e2e"
BUSYBOX = f"{ci.MIRROR}/busybox:stable-musl"
SERVER = '''import http.server
import os

HOST, KEY = os.environ.get("ONLY_FOR", ""), os.environ.get("STRIPE_KEY", "not set")


class Site(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ok = not HOST or self.headers.get("Host", "").split(":")[0] == HOST
        self.send_response(200 if ok else 400)
        self.end_headers()
        self.wfile.write(KEY.encode() if ok else b"DisallowedHost")


http.server.ThreadingHTTPServer(("", int(os.environ["PORT"])), Site).serve_forever()
'''
NGINX = "server {\n  listen 80;\n  location / { root /usr/share/nginx/html; }\n}\n"
REPOS = {
    "ownpython": {"server.py": SERVER, "requirements.txt": "",
                  "Dockerfile": f'FROM {ci.MIRROR}/python:3.12-alpine\nCOPY server.py /app/server.py\nUSER 10001\nEXPOSE 8080\nCMD ["python", "-u", "/app/server.py"]\n'},
    "ownnginx": {"index.html": "own page\n", "site.conf": NGINX,
                 "Dockerfile": f"FROM {ci.MIRROR}/nginx:1.29-alpine\nCOPY site.conf /etc/nginx/conf.d/default.conf\nCOPY index.html /usr/share/nginx/html/\n"},
    "owndebian": {"index.html": "own page\n",
                  "Dockerfile": f"FROM {ci.MIRROR}/debian:bookworm-slim\nCOPY --from={BUSYBOX} /bin/httpd /usr/local/bin/httpd\nCOPY index.html /www/\n"
                                'CMD ["httpd", "-f", "-p", "8080", "-h", "/www"]\n'},
    "ownscratch": {"index.html": "own page\n",
                   "Dockerfile": f'FROM scratch\nCOPY --from={BUSYBOX} /bin/httpd /httpd\nCOPY index.html /www/\nEXPOSE 8080\nCMD ["/httpd", "-f", "-p", "8080", "-h", "/www"]\n'},
}
check, ctl = ci.check, ci.ctl


def docker(*args: str, ok: bool = True) -> str:
    r = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=600)
    if ok and r.returncode:
        raise RuntimeError(f"docker {args[0]}: {r.stderr.strip()[-400:]}")
    return r.stdout.strip()


def built(d: Path, name: str) -> str:
    """The image CI would have built, in this server's registry, by digest."""
    tag = f"{REPO}/{name}:1"
    docker("build", "-q", "-t", tag, str(d))
    docker("push", "-q", tag)
    digest = next(x for x in json.loads(docker("image", "inspect", "-f", "{{json .RepoDigests}}", tag)) if x.startswith(f"{REPO}/{name}@"))
    docker("rmi", tag, ok=False)
    return digest


def written(d: Path, files: dict) -> Path:
    for rel, text in files.items():
        (d / rel).parent.mkdir(parents=True, exist_ok=True)
        (d / rel).write_text(text)
    return d


def no_shell(pr: dict) -> list[str]:
    return [r["text"] for r in pr["risk"]["items"] if r["level"] == "high" and "no shell" in r["text"]]


def launch(ctx, d: Path, name: str, secrets: dict) -> dict:
    """What Bridge does between "Review" and "live": the last progress it would draw."""
    analysis = onboarding.analyze(d)
    job = onboarding.apply(pctl, ctx, analysis, {"name": name, "image": built(d, name), "private": False}, secrets, "test")
    end, got = time.time() + 300, {}
    while time.time() < end:
        got = onboarding.progress(pctl, ctx, name, "production", job["commit"], job["unit"], job["since"])
        if all(s["state"] == "done" for s in got["stages"]) or any(s["state"] == "failed" for s in got["stages"]):
            break
        time.sleep(1)
    return got


def explained(app: str) -> dict:
    r = subprocess.run(["pctl", "--json", "explain", app, "production"], capture_output=True, text=True, timeout=120)
    got = json.loads(r.stdout)
    return got.get("failure") or got


def launching(ctx, d: Path) -> None:
    for name, files in REPOS.items():
        written(d / name, files)
    options = {"name": "ownscratch", "image": f"{REPO}/x@sha256:" + "0" * 64}
    before = no_shell(onboarding.propose(pctl, ctx, onboarding.analyze(d / "ownscratch"), options))
    line = before[0].split(": ")[-1].replace("busybox:stable-musl", BUSYBOX) if before else ""          # the same image, from where this test may pull
    f = d / "ownscratch" / "Dockerfile"
    f.write_text(f.read_text() + line + "\n")
    after = no_shell(onboarding.propose(pctl, ctx, onboarding.analyze(d / "ownscratch"), options))
    check("told_first", len(before) == 1 and line.startswith("COPY --from=") and not after, before=before, after=after)
    key = f"sk_{os.getpid()}"
    came = {n: launch(ctx, d / n, n, {"STRIPE_KEY": key} if n == "ownpython" else {}) for n in REPOS}
    pages = {n: ci.page(ctx, n, "/") for n in REPOS}
    want = {n: (200, key if n == "ownpython" else "own page\n") for n in REPOS}
    check("live", pages == want, pages=pages, stages={n: [s for s in g["stages"] if s["state"] != "done"] for n, g in came.items()},
          why={n: explained(n) for n in REPOS if pages[n] != want[n]})
    inside = docker("exec", ci.container(ctx, "ownpython", "web"), "cat", "/run/secrets/STRIPE_KEY", ok=False)
    check("variable", pages["ownpython"] == (200, key) and inside == key, page=pages["ownpython"], file=inside)


def changing(ctx) -> None:
    value = "it's \"two\" words, $HOME #1 and \\"
    r = subprocess.run(["pctl", "secrets", "set", "ownpython", "production", "STRIPE_KEY"], input=value + "\n", capture_output=True, text=True, timeout=300)
    rc, said = ctl("reconcile")
    got = ci.page(ctx, "ownpython", "/")
    check("changed", r.returncode == 0 and rc == 0 and got == (200, value), set=(r.stdout + r.stderr)[-500:], rc=rc, said=said[-600:], got=got)


def failing(ctx) -> None:
    host = pctl.build_spec(ctx, "ownpython", "production")["env_config"]["hosts"][0]
    was = ctx.active("ownpython", "production")["release"]
    compose = "apps/ownpython/compose.yaml"
    ci.commit(ctx, "only for its own name", lambda repo: ci.change(repo / compose, '      PORT: "8080"', f'      PORT: "8080"\n      ONLY_FOR: "{host}"'))
    rc, said = ctl("reconcile")                              # or the server's own pass was first: then this one only waited for it
    got = explained("ownpython")
    check("health_said", got.get("class") == "health_answer" and "400" in got.get("title", "") and "ALLOWED_HOSTS" in json.dumps(got)
          and ctx.active("ownpython", "production")["release"] == was and ci.page(ctx, "ownpython", "/")[0] == 200, rc=rc, said=said[-600:], got=got)
    text = '    healthcheck:\n      test: ["CMD", "/bin/healthcheck", "http://127.0.0.1:8080/"]\n      interval: 5s\n      start_interval: 1s\n      start_period: 5s\n      retries: 2\n'

    def older(repo: Path) -> None:                          # as Launch wrote it up to 0.26
        f = repo / "apps/ownnginx/compose.yaml"
        head, _, rest = f.read_text().partition("    healthcheck:\n")
        f.write_text(head + text + "    stop_grace_period:" + rest.split("    stop_grace_period:", 1)[1])
    ci.commit(ctx, "the check of before", older)
    rc, said = ctl("reconcile")
    got = explained("ownnginx")
    check("no_program", got.get("class") == "health_program" and "/bin/healthcheck" in str(got.get("evidence")) and ci.page(ctx, "ownnginx", "/")[0] == 200,
          rc=rc, said=said[-600:], got=got)


def main() -> int:
    argparse.ArgumentParser(description=__doc__.splitlines()[0]).parse_args()
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    os.umask(0o022)
    ctx = pctl.Ctx()
    with tempfile.TemporaryDirectory(prefix="own-image-") as d:
        try:
            for part in (lambda: launching(ctx, Path(d)), lambda: changing(ctx), lambda: failing(ctx)):
                part()
        except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
            check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
        finally:
            ci.away(ctx, *REPOS)
    failed = [r["check"] for r in ci.RESULTS if not r["ok"]]
    print(f"apps from their own Dockerfile: {len(ci.RESULTS) - len(failed)} of {len(ci.RESULTS)} passed"
          + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(ci.RESULTS) < CHECKS else 0


if __name__ == "__main__":
    sys.exit(main())
