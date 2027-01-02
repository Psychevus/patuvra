#!/usr/bin/env python3
"""Docker Compose files as people have them, brought in on an installed server (docs/compose-import.md, R14-104 to R14-109, R14-261 to R14-276).

    sudo python3 tests/realistic/compose_import_e2e.py

Real images (about 550 MB): WordPress with MariaDB, and a database page with PostgreSQL. Both start as root under `docker run`,
keep their data for accounts of their own, and none of them came up here before 0.27. The apps are taken away at the end.

  review      the file without a name: what it becomes, and how to go on; nothing is written
  imported    `--yes` answers when the app is live, under the name in the file
  owners      each new volume belongs to the account its image keeps its data for
  first_page  the app answers through the edge: its first page sends to its own full address
  kept        the data is there after the next deploy
  missing     an image that does not exist: one line that names it, exit 1, and the same again on a second try
  killed      an import that was killed in the middle is no import that runs: the next one goes through
  alpine      PostgreSQL's Alpine image is taken on Debian, the second name that `links` gives it leads there, and it is live
  bridge      the same from Bridge: review, start, and its progress to the end
  knots       values from an .env file in a tag, a port and a command, two passwords under one name, a container's name as an address, a folder that
              two services share, the app's own address: what each part sees is right, and no secret is in Git
  empty       a volume that stayed empty is still the app's own under the next release, though the image's folder there is root's

One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import console  # noqa: E402
import pctl  # noqa: E402

MIRROR = "mirror.gcr.io/library"
BLOG = f"""name: importblog
services:
  db:
    image: {MIRROR}/mariadb:11.4.4
    restart: always
    volumes: ["db_data:/var/lib/mysql"]
    environment:
      - MARIADB_ROOT_PASSWORD=somewordpress
      - MARIADB_DATABASE=wordpress
      - MARIADB_USER=wordpress
      - MARIADB_PASSWORD=wordpress
    healthcheck:
      test: ["CMD", "healthcheck.sh", "--connect", "--innodb_initialized"]
      interval: 5s
      start_period: 60s
  wordpress:
    image: {MIRROR}/wordpress:6.7.1-php8.3-apache
    restart: always
    ports: ["80:80"]
    volumes: ["wp_data:/var/www/html"]
    depends_on: {{db: {{condition: service_healthy}}}}
    environment:
      - WORDPRESS_DB_HOST=db
      - WORDPRESS_DB_USER=wordpress
      - WORDPRESS_DB_PASSWORD=wordpress
      - WORDPRESS_DB_NAME=wordpress
volumes:
  db_data:
  wp_data:
"""
TABLES = f"""services:
  page:
    image: {MIRROR}/adminer:4
    command: ["php", "-S", "0.0.0.0:8080", "-t", "/var/www/html"]
    ports: ["8080:8080"]
    links: ["my-db:database"]
    environment: {{ADMINER_DEFAULT_SERVER: database}}
    depends_on: {{my-db: {{condition: service_healthy}}}}
  my-db:
    image: {MIRROR}/postgres:16-alpine
    environment: {{POSTGRES_PASSWORD: example}}
    volumes: ["pg:/var/lib/postgresql/data"]
    healthcheck: {{test: ["CMD-SHELL", "pg_isready -U postgres"], interval: 5s}}
volumes:
  pg:
"""
# BusyBox has an empty /var/www of root's
KNOTS = """services:
  front:
    image: ${REPOSITORY:-MIRROR}/busybox:${TAG}
    container_name: knots-front
    ports: ["${HTTP_PORT:-8088}:8080"]
    environment:
      PUBLIC_URL: ${PUBLIC_URL:-http://localhost:8088}
      WORDS: ${WORDS:-none}
      PASSWORD: ${FRONT_PASSWORD}
      BACK: http://knots-back:8081
      LATER: "no"
    command:
      - sh
      - -c
      - |
        mkdir -p /tmp/www && cd /tmp/www
        [ "$$LATER" = no ] || echo "$$LATER" > /var/www/said
        while :; do
          { echo "url $$PUBLIC_URL"; echo "words $$WORDS"; echo "front $$PASSWORD"; echo "file $$(cat /data/said)"
            wget -qO- -T 3 "$$BACK/said"; echo "later $$(cat /var/www/said)"; } > /tmp/new 2>/dev/null
          mv /tmp/new index.html; sleep 1
        done &
        exec httpd -f -p 8080 -h /tmp/www
    volumes: ["both:/data", "later:/var/www"]
    depends_on: [back]
  back:
    image: ${REPOSITORY:-MIRROR}/busybox:${TAG}
    container_name: knots-back
    environment:
      PASSWORD: ${BACK_PASSWORD}
    command: ["sh", "-c", "mkdir -p /tmp/www; echo back $$PASSWORD token $$0 > /tmp/www/said; echo shared > /data/said; exec httpd -f -p 8081 -h /tmp/www", "${ADMIN_TOKEN}"]
    volumes: ["both:/data"]
volumes:
  both:
  later:
""".replace("MIRROR", MIRROR)
KNOTS_ENV = 'TAG=1.37\nWORDS="two words"\nFRONT_PASSWORD=front-4711-Zq\nBACK_PASSWORD=back-0815-Kx\nADMIN_TOKEN=token-31337-Wy\n'
MISSING = "services:\n  importgone:\n    image: gcr.io/distroless/static:this-tag-does-not-exist\n    ports: ['80:80']\n"
RESULTS: list[dict] = []


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **({} if ok else detail)})
    print(json.dumps(RESULTS[-1]), flush=True)


def ctl(*args: str, timeout: int = 900) -> tuple[int, str]:
    r = subprocess.run(["pctl", *args], capture_output=True, text=True, timeout=timeout)
    return r.returncode, r.stdout + r.stderr


def state_of(name: str) -> dict:
    return json.loads(subprocess.run(["pctl", "--json", "import", "status", name], capture_output=True, text=True, timeout=60).stdout)


def owner(ctx, app: str, vol: str) -> int:
    """The user the container sees as the volume's owner."""
    at = subprocess.run(["docker", "volume", "inspect", "-f", "{{.Mountpoint}}", pctl.vol_name(app, "production", vol)],
                        capture_output=True, text=True, timeout=30, check=True).stdout.strip()
    return os.lstat(at).st_uid - ctx.host_uid(0)


def request(ctx, app: str, path: str) -> urllib.request.Request:
    """What a browser sends to the front door for this app."""
    host = pctl.build_spec(ctx, app, "production")["env_config"]["hosts"][0]
    gate = pctl.route_gate(ctx, pctl.build_spec(ctx, app, "production")).get("gate")
    return urllib.request.Request(ctx.p["proxy_url"].rstrip("/") + path, headers={
        "Host": host, **({"Cookie": f"{pctl.PREVIEW_COOKIE}={gate}"} if gate else {})})


def page(ctx, app: str, path: str) -> tuple[int, str]:
    return answer(request(ctx, app, path))


def answer(r: urllib.request.Request) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(r, timeout=60) as a:
            return a.status, a.read(200_000).decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(2000).decode(errors="replace")


def blog(ctx, d: Path) -> None:
    f = d / "blog.yaml"
    f.write_text(BLOG)
    rc, said = ctl("import", "compose", str(f))
    check("review", rc == 0 and said.rstrip().endswith("import: add --yes") and "importblog: 2 services" in said
          and state_of("importblog")["state"] == "none", said=said[-1500:])
    rc, said = ctl("import", "compose", str(f), "--yes")
    st = state_of("importblog")
    check("imported", rc == 0 and st["state"] == "live" and "importblog: committed" in said, rc=rc, said=said[-1500:], status=st)
    who = {v: owner(ctx, "importblog", v) for v in ("db_data", "wp_data")}
    check("owners", who == {"db_data": 999, "wp_data": 33}, got=who)
    code, text = page(ctx, "importblog", "/wp-admin/install.php")
    check("first_page", code == 200 and "WordPress" in text and "database connection" not in text, code=code, text=text[:600])
    mark = f"mark-{os.getpid()}"
    run = lambda sql: subprocess.run(["docker", "exec", container(ctx, "importblog", "db"), "mariadb", "-uroot", "-psomewordpress", "wordpress", "-N", "-e", sql],  # noqa: E731
                                     capture_output=True, text=True, timeout=60)
    made = run(f"CREATE TABLE marks (m varchar(40)); INSERT INTO marks VALUES ('{mark}')")
    before = container(ctx, "importblog", "db")
    commit(ctx, "another release", lambda repo: change(repo / "apps" / "importblog" / "paas.toml", "drain_seconds = 5", "drain_seconds = 6"))
    rc, said = ctl("reconcile")
    got = run("SELECT m FROM marks")
    check("kept", made.returncode == 0 and rc == 0 and before != container(ctx, "importblog", "db") and mark in got.stdout
          and owner(ctx, "importblog", "db_data") == 999 and page(ctx, "importblog", "/wp-admin/install.php")[0] == 200,
          before=before, made=made.stderr[-300:], rc=rc, said=said[-600:], got=got.stdout + got.stderr[-300:])


def change(f: Path, was: str, now: str) -> None:
    text = f.read_text()
    assert was in text
    f.write_text(text.replace(was, now))


def commit(ctx, said: str, edit) -> None:
    """A change to the state repository, signed as Bridge signs its own."""
    signer = next(s for s in pctl.gitops_status(ctx)["signers"] if s.get("signing_key"))
    with tempfile.TemporaryDirectory() as tmp:
        pctl.git(ctx, "clone", "--quiet", "--branch", ctx.p["repo_branch"], ctx.p["repo_url"], tmp)
        edit(Path(tmp))
        pctl.git(ctx, "-C", tmp, "add", "-A")
        pctl.git(ctx, "-C", tmp, "-c", "user.name=test", "-c", f"user.email={signer['principal']}", "-c", "gpg.format=ssh",
                 "-c", f"user.signingkey={signer['signing_key']}", "commit", "-q", "-S", "-m", said)
        pctl.git(ctx, "-C", tmp, "push", "--quiet", "origin", f"HEAD:{ctx.p['repo_branch']}")


def a_pass(job: str = "reconcile") -> int:
    """One run of a timer's job that has read what is there now: a start while the timer's own run goes joins that one, and it may have read everything before."""
    unit = f"paas-{job}.service"
    return subprocess.run(["sh", "-c", f'until [ "$(systemctl show -p ActiveState --value {unit})" != activating ]; do sleep 1; done; systemctl start {unit}'],
                          capture_output=True, text=True, timeout=1800).returncode


def container(ctx, app: str, service: str) -> str:
    return subprocess.run(["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={ctx.active(app, 'production')['project']}",
                           "--filter", f"label=com.docker.compose.service={service}"], capture_output=True, text=True, timeout=30).stdout.split()[0]


def own_copy(repo: str, source: str) -> str:
    """The image `source` in this server's own registry, by digest. A new server lets apps name no other registry (platform.toml,
    [policy]), and an import copies what it names itself. The label makes it an image of this run alone."""
    def docker(*args: str) -> str:
        return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=600, check=True).stdout.strip()
    docker("pull", "-q", source)
    c = docker("create", "--label", "paas.scratch=true", source)
    docker("commit", "--change", f"LABEL e2e={os.getpid()}", c, f"{repo}:1")
    docker("rm", "-v", c)                                    # with the volumes Docker made for what the image declares
    docker("push", "-q", f"{repo}:1")
    digest = next(d for d in json.loads(docker("image", "inspect", "-f", "{{json .RepoDigests}}", f"{repo}:1")) if d.startswith(repo + "@"))
    subprocess.run(["docker", "rmi", f"{repo}:1"], capture_output=True, timeout=600)
    return digest


def gone(d: Path) -> None:
    f = d / "gone.yaml"
    f.write_text(MISSING)
    said = [ctl("import", "compose", str(f), "--yes") for _ in range(2)]
    check("missing", all(rc == 1 and "importgone: gcr.io/distroless/static: no such image or tag, 'this-tag-does-not-exist'" in t
                         and "Traceback" not in t for rc, t in said) and state_of("importgone")["state"] == "failed", said=said)


def tables(ctx, d: Path) -> None:
    f = d / "tables.yaml"
    f.write_text(TABLES)
    p = subprocess.Popen(["pctl", "import", "compose", str(f), "--name", "importtables", "--yes"], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    end = time.time() + 120
    while time.time() < end and p.poll() is None and not any("copying" in str(i.get("state")) for i in state_of("importtables").get("images") or []):
        time.sleep(0.1)
    busy = ctl("import", "compose", str(f), "--name", "importtables", "--yes")          # beside one that is at work
    alive = p.poll() is None
    os.killpg(p.pid, signal.SIGKILL)
    p.wait()
    left = state_of("importtables")["state"]
    rc, said = ctl("import", "compose", str(f), "--name", "importtables", "--yes")
    st = state_of("importtables")
    check("killed", alive and busy[0] == 1 and "already running" in busy[1] and left == "fetching" and "already running" not in said,
          alive=alive, busy=busy, left=left, said=said[-600:])
    there = rc == 0 and subprocess.run(["docker", "exec", container(ctx, "importtables", "page"), "php", "-r", 'echo @fsockopen(getenv("ADMINER_DEFAULT_SERVER"), 5432) ? "there" : "";'],
                                       capture_output=True, text=True, timeout=60).stdout
    check("alpine", rc == 0 and st["state"] == "live" and there == "there" and owner(ctx, "importtables", "pg") == 999
          and page(ctx, "importtables", "/")[0] == 200, rc=rc, there=there, said=said[-1200:], status=st)


def asking(ctx):
    """Requests as Bridge's page sends them, with an admin's session."""
    token = console.mint_token(ctx.run, "admin", 900)

    def ask(path: str, body: dict | None = None) -> tuple[int, dict]:
        r = urllib.request.Request("http://127.0.0.1:7070" + path, data=None if body is None else json.dumps(body).encode(), headers={
            "Host": "127.0.0.1:7070", "Origin": "http://127.0.0.1:7070", "Content-Type": "application/json", "Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(r, timeout=120) as a:
                return a.status, json.loads(a.read())
        except urllib.error.HTTPError as e:
            return e.code, {"error": e.read(1000).decode(errors="replace")}
    return ask


def bridge(ctx) -> None:
    """The dialog's own requests: the review, the start as a unit of its own, and the progress it draws."""
    ask = asking(ctx)
    opts = {"name": "importbridge"}
    c1, plan = ask("/api/import/propose", {"text": TABLES, "options": opts})
    c2, job = ask("/api/import/apply", {"text": TABLES, "options": opts})
    seen, end = [], time.time() + 600
    st: dict = {}
    while c2 == 200 and time.time() < end:
        _, st = ask("/api/import/status?app=importbridge")
        if not seen or seen[-1] != st.get("state"):
            seen.append(st.get("state"))
        if st.get("state") in ("live", "not-live", "failed"):
            break
        time.sleep(1)
    check("bridge", c1 == c2 == 200 and plan.get("mode") == "local-commit" and not plan["blocked"] and seen[-1:] == ["live"]
          and {i["state"] for i in st.get("images") or []} == {"ready"} and page(ctx, "importbridge", "/")[0] == 200,
          codes=[c1, c2], plan=plan.get("findings", plan), job=job, seen=seen, status=st)


def knots(ctx, d: Path) -> None:
    (d / "knots.yaml").write_text(KNOTS)
    (d / "knots.env").write_text(KNOTS_ENV)
    rc, said = ctl("import", "compose", str(d / "knots.yaml"), "--env-file", str(d / "knots.env"), "--name", "importknots", "--memory", "64m", "--yes")
    at = ctx.repo / "apps" / "importknots"
    want = [f"url https://importknots.{ctx.p['domain']}", "words two words", "front front-4711-Zq", "file shared", "back back-0815-Kx token token-31337-Wy"]
    code, text = seen(ctx, "importknots", want[-1]) if rc == 0 else (0, "")
    plain = [w for w in ("4711", "0815", "31337") for f in (at.iterdir() if at.is_dir() else ()) if w.encode() in f.read_bytes()]
    check("knots", rc == 0 and code == 200 and text.splitlines()[:5] == want and not plain, rc=rc, said=said[-1200:], code=code, text=text, plain=plain)
    who = owner(ctx, "importknots", "later")
    commit(ctx, "it writes there now", lambda repo: change(repo / "apps" / "importknots" / "compose.yaml", 'LATER: "no"', 'LATER: "it does"'))
    rc, said = ctl("deploy", "importknots", "production")
    text = seen(ctx, "importknots", "later it does")[1] if rc == 0 else ""
    now = owner(ctx, "importknots", "later")
    check("empty", rc == 0 and "later it does" in text and who == now == 10001, rc=rc, said=said[-900:], text=text, owner=[who, now])


def seen(ctx, app: str, what: str) -> tuple[int, str]:
    """The first page once it holds this line, or as it is after fifteen seconds."""
    end = time.time() + 15
    while what not in (got := page(ctx, app, "/"))[1].splitlines() and time.time() < end:
        time.sleep(0.5)
    return got


def away(ctx, *names: str) -> None:
    """These apps leave Git, signed, and then the server. After each part, not at the end: a small server has memory for one."""
    here = [n for n in names if (ctx.repo / "apps" / n).exists()]
    if here:
        commit(ctx, "the import test's apps go", lambda repo: [shutil.rmtree(repo / "apps" / n) for n in here if (repo / "apps" / n).exists()])
        ctl("reconcile")
    for n in here:
        rc, said = ctl("destroy", n, "production", "--purge-volumes", "--yes")
        if rc:
            print(f"{n} stays: {said[-300:]}", file=sys.stderr)
    for n in names:
        for f in (ctx.state / "imports").glob(f"{n}.*.json"):
            f.unlink()


def main() -> int:
    argparse.ArgumentParser(description=__doc__.splitlines()[0]).parse_args()
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    os.umask(0o022)
    ctx = pctl.Ctx()
    with tempfile.TemporaryDirectory(prefix="compose-import-") as d:
        for app, part in (("importblog", lambda: blog(ctx, Path(d))), ("importgone", lambda: gone(Path(d))),
                          ("importtables", lambda: tables(ctx, Path(d))), ("importbridge", lambda: bridge(ctx)), ("importknots", lambda: knots(ctx, Path(d)))):
            try:
                part()
            except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
                check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
            finally:
                away(ctx, app)
    failed = [r["check"] for r in RESULTS if not r["ok"]]
    print(f"Compose files on an installed server: {len(RESULTS) - len(failed)} of {len(RESULTS)} passed"
          + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(RESULTS) < 11 else 0


if __name__ == "__main__":
    sys.exit(main())
