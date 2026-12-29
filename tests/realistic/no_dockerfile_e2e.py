#!/usr/bin/env python3
"""Projects without a Dockerfile on an installed server: from their address in Bridge to the push that changes their database (docs/recipes.md, R14-346 to
R14-364).

    sudo python3 tests/realistic/no_dockerfile_e2e.py

What is real: four private repositories on a Git server beside the platform (forge_e2e.py), the requests that Bridge's own pages send, the recipes, the
builds in the build container with npm, PyPI and Go's modules, PostgreSQL as a service of this server, and the releases that come of them. The apps are
those of recipe_samples.py, which every one of them once did not build, not start, or ran without its tables.

  site           a page whose styles npm makes: built, served, and nothing of its source can be read
  asks           a push whose build asks for the database: the old page stays, and the reason names the variable and what to do
  site_next      the next good push is the new page
  offered        a Flask app: a database made in Bridge is offered for its address, and the wizard's file binds it and runs `flask db upgrade`
  bound          it is live with the table that its first migration made; the command ran once
  second         a push with a second migration: that one ran, the first did not run again, and no visitor saw an error meanwhile
  bad_migration  one that fails: the release before it serves on, and the reason is the database's own words
  mended         the next push goes live
  again          removed with its database, and launched again from the same commit: live, with its tables
  before         a Node app launched before its database: not live, and its file has the lines for the database and for the migrations
  later          the command in that file, then those lines switched on: the image is built anew with the tool in it, and the app is live with its table
  beside         a Go program finds the templates and the files that lie beside it in the repository

The apps, the databases, the Git server and the build setting are taken away or put back at the end. One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import threading
import time
import tomllib
import traceback
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import compose_import_e2e as ci  # noqa: E402
import forge_e2e as fg  # noqa: E402
import jobs  # noqa: E402
import pctl  # noqa: E402
import recipe_samples as samples  # noqa: E402
import services  # noqa: E402

CHECKS, SAY, BEGAN = 12, samples.SAY, pctl.iso()
SITE, FLASK, NODE, GO, BASE = "nodocker-site", "nodocker-flask", "nodocker-notes", "nodocker-go", "nodocker-db"
APPS = (SITE, FLASK, NODE, GO)
check, ctl = ci.check, ci.ctl
STARS = ("from alembic import op\nrevision = 'b2'\ndown_revision = 'a1'\n\n\ndef upgrade():\n    op.execute('{}')\n\n\ndef downgrade():\n    pass\n")


class Owner:
    """Who sits before Bridge: every request is one that its pages send."""

    def __init__(self, ctx, forge: fg.Forge, d: Path):
        self.ctx, self.forge, self.d, self.ask = ctx, forge, d, ci.asking(ctx)

    def repository(self, app: str, files: dict[str, str]) -> tuple[fg.Repo, str, dict]:
        """A new repository with these files, connected and looked at: (it, its first commit, what the wizard says of it)."""
        repo = fg.Repo(self.forge, self.d, app)
        commit = repo.push("one", files=files)
        said: dict = {}
        for _ in range(4):
            more = {"fingerprint": next(f for f in self.forge.fingerprints() if f in str(said))} if said.get("state") == "host" else {}
            code, said = self.ask("/api/repo/connect", {"app": app, "url": repo.address, **more})
            if said.get("state") == "key":
                repo.let_in(said["key"]["public_key"])
            elif said.get("state") != "host":
                break
        if said.get("state") != "ok":
            raise RuntimeError(f"{app}: its repository cannot be connected: {code} {said}")
        return repo, commit, self.look(app, repo)

    def look(self, app: str, repo: fg.Repo) -> dict:
        code, a = self.ask("/api/onboarding/analyze", {"source": {"type": "url", "url": repo.address, "app": app}})
        if code != 200:
            raise RuntimeError(f"{app}: not looked at: {code} {a}")
        return a

    def options(self, app: str, a: dict, **more) -> dict:
        return {"name": app, "environments": ["production"], "memory": a["sizing"]["memory"], **more}

    def propose(self, app: str, a: dict, **more) -> tuple[dict, dict]:
        """(the proposal, its paas.toml)"""
        code, p = self.ask("/api/onboarding/propose", {"id": a["id"], "options": self.options(app, a, **more)})
        if code != 200:
            raise RuntimeError(f"{app}: no proposal: {code} {p}")
        return p, tomllib.loads(p["files"][f"apps/{app}/paas.toml"])

    def launch(self, app: str, a: dict, seconds: int = 900, **more) -> dict:
        """Launched, and watched to its end; a release that the risk gate holds is approved, as the page offers it."""
        code, on = self.ask("/api/onboarding/apply", {"id": a["id"], "options": self.options(app, a, **more), "secrets": {}})
        if code != 200:
            raise RuntimeError(f"{app}: not launched: {code} {on}")
        end, st = time.time() + seconds, {}
        while time.time() < end and not st.get("done"):
            ctl("autodeploy", "run", app)
            code, st = self.ask("/api/onboarding/progress?" + urllib.parse.urlencode({k: on[k] for k in ("app", "env", "commit", "unit", "since")}))
            if st.get("pending"):
                self.ask("/api/onboarding/approve", {"app": app, "env": "production", "release": st["pending"]["release"]})
            time.sleep(1)
        return st


def text(ctx, app: str, path: str = "/") -> tuple[int, str]:
    code, said = ci.page(ctx, app, path)
    return code, said.strip()


def rows(service: str, database: str, sql: str) -> str:
    return fg.sh("docker", "exec", services.container(service), "psql", "-U", "postgres", "-d", database, "-XtAc", sql).strip()


def ran(ctx, app: str) -> list[str]:
    """How each release's own command ended, oldest first, since this run of the test set the app up: what an app of that name ran before stays on record."""
    f = jobs.ledger_path(ctx, app, "production")
    return [r["phase"] for r in map(json.loads, f.read_text().splitlines() if f.exists() else ()) if r["phase"] in ("done", "failed", "interrupted") and r["ts"] >= BEGAN]


def site(ctx, owner: Owner) -> None:
    spec = samples.SITES["page-with-tailwind"]
    repo, _, a = owner.repository(SITE, spec["files"])
    st = owner.launch(SITE, a)
    pages = {path: text(ctx, SITE, path) for path in ("/", *spec["pages"], "/package.json", "/src/in.css", "/.git/HEAD")}
    check("site", st.get("result") == "active" and (a.get("recipe") or {}).get("label") == spec["expect"] and SAY in pages["/"][1]
          and all(pages[p][0] == 200 and what in pages[p][1] for p, what in spec["pages"].items()) and all(pages[p][0] == 404 for p in list(pages)[-3:]),
          status=st, recipe=a.get("recipe"), pages={p: (c, t[:200]) for p, (c, t) in pages.items()})

    was = (repo.src / "package.json").read_text()
    c = repo.push("the build asks for the database", files={"package.json": was.replace('"build": "', '"build": "node ask.js && '), "ask.js": "if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is not set');\n"})
    rec = fg.until(c, app=SITE)
    log = ctl("build", "log", SITE)[1]
    check("asks", rec.get("state") == "build-failed" and "DATABASE_URL" in str(rec.get("detail")) and SAY in text(ctx, SITE)[1], status=rec, log=log[-900:])

    c = repo.push("another page", files={"package.json": was, "public/index.html": samples.PAGE.replace(SAY, "the second page")})
    rec = fg.until(c, app=SITE)
    check("site_next", rec.get("state") == "live" and "the second page" in text(ctx, SITE)[1], status=rec, page=text(ctx, SITE))


class Visitors:
    """Somebody who asks for the first page all the time: how often, and what was no answer."""

    def __init__(self, ctx, app: str):
        self.asked, self.bad, self.stop = 0, [], threading.Event()
        self.request = ci.request(ctx, app, "/")        # once: a visitor does not read the state repository, of which a push writes the files meanwhile
        self.t = threading.Thread(target=self.run, daemon=True)

    def run(self) -> None:
        while not self.stop.wait(0.05):
            self.asked += 1
            try:
                got = ci.answer(self.request)
            except (OSError, ValueError) as e:
                got = (0, f"{type(e).__name__}: {e}")
            if got[0] != 200 or not got[1].startswith(SAY):
                self.bad.append((got[0], got[1][:120]))

    def __enter__(self) -> Visitors:
        self.t.start()
        return self

    def __exit__(self, *_) -> None:
        self.stop.set()
        self.t.join(30)


def flask(ctx, owner: Owner) -> None:
    spec = samples.STORED["flask-migrate"]
    repo, _, a = owner.repository(FLASK, spec["files"])
    before = owner.propose(FLASK, a)[0]["can_run_here"]
    made = owner.ask("/api/services/create", {"kind": "postgres", "name": BASE, "memory": "96m"})
    p, paas = owner.propose(FLASK, a, bind={"DATABASE_URL": BASE})
    check("offered", [v["name"] for v in before] == ["DATABASE_URL"] and BASE not in before[0]["services"] and made[0] == 200 and BASE in p["can_run_here"][0]["services"]
          and p["validation"]["ok"] and paas.get("release") == {"command": ["flask", "db", "upgrade"]} and "DATABASE_URL" not in p["secrets_required"]
          and paas.get("bindings") == {"DATABASE_URL": {"service": BASE, "inject": "env", "scheme": "postgresql"}}, before=before, made=made, proposal=p)
    st = owner.launch(FLASK, a, bind={"DATABASE_URL": BASE}, without=p["secrets_required"])
    db = "nodocker_flask_production"
    tables = rows(BASE, db, "select count(*) from note")
    check("bound", st.get("result") == "active" and text(ctx, FLASK) == (200, SAY) and ran(ctx, FLASK) == ["done"] and tables == "1", status=st, page=text(ctx, FLASK),
          commands=ran(ctx, FLASK), notes=tables)

    code = (repo.src / "notes/__init__.py").read_text()
    with Visitors(ctx, FLASK) as v:
        c = repo.push("stars", files={"migrations/versions/b2_stars.py": STARS.format("alter table note add column stars integer not null default 5"),
                                      "notes/__init__.py": code.replace("select text from note", "select text || stars from note")})
        rec = fg.until(c, app=FLASK)
        time.sleep(2)
    state = rows(BASE, db, "select (select string_agg(version_num, ',') from alembic_version), (select count(*) from note)")
    check("second", rec.get("state") == "live" and text(ctx, FLASK) == (200, SAY + "5") and ran(ctx, FLASK) == ["done", "done"] and state == "b2|1" and v.asked > 50 and not v.bad,
          status=rec, page=text(ctx, FLASK), commands=ran(ctx, FLASK), state=state, asked=v.asked, bad=v.bad[:5])

    third = STARS.replace("'b2'", "'c3'").replace("'a1'", "'b2'")
    c = repo.push("a migration that fails", files={"migrations/versions/c3_votes.py": third.format("alter table votes add column stars integer")})
    rec = fg.until(c, app=FLASK)
    said = ctl("explain", FLASK, "production")[1]
    check("bad_migration", rec.get("state") == "failed" and text(ctx, FLASK) == (200, SAY + "5") and ran(ctx, FLASK)[2:] == ["failed"]
          and 'relation "votes" does not exist' in said, status=rec, page=text(ctx, FLASK), commands=ran(ctx, FLASK), said=said[-1500:])
    c = repo.push("the migration is right now", files={"migrations/versions/c3_votes.py": third.format("create table votes (id serial primary key)")})
    rec = fg.until(c, app=FLASK)
    check("mended", rec.get("state") == "live" and text(ctx, FLASK) == (200, SAY + "5") and rows(BASE, db, "select count(*) from votes") == "0", status=rec, page=text(ctx, FLASK),
          commands=ran(ctx, FLASK))


    # somebody starts over: the release has the id that it had, and nothing of what was recorded about it is true for the new database
    ci.away(ctx, FLASK)
    drop(BASE)
    made = owner.ask("/api/services/create", {"kind": "postgres", "name": BASE, "memory": "96m"})
    st = owner.launch(FLASK, owner.look(FLASK, repo), bind={"DATABASE_URL": BASE}, without=p["secrets_required"], seconds=240)
    check("again", made[0] == 200 and st.get("result") == "active" and text(ctx, FLASK) == (200, SAY + "5") and ran(ctx, FLASK)[-1:] == ["done"], status=st, page=text(ctx, FLASK),
          commands=ran(ctx, FLASK), record=fg.record(FLASK))


def notes(ctx, owner: Owner) -> None:
    """As people do it who look at the app first and think of its database then."""
    _, _, a = owner.repository(NODE, {**samples.STORED["sequelize"]["files"], "began.txt": BEGAN})        # an image that no earlier run of this test has made
    p, _ = owner.propose(NODE, a)
    st = owner.launch(NODE, a, without=p["secrets_required"])
    f = ctx.repo / "apps" / NODE / "paas.toml"
    lines = f.read_text()
    command = re.search(r"`pctl (service create postgres [a-z0-9-]+)`, then switch these lines on", lines)
    check("before", p["release_needs"] == ["DATABASE_URL"] and st.get("done") and st.get("result") == "failed" and bool(command) and "# [release]" in lines and not ran(ctx, NODE),
          proposal=p, status=st, lines=lines, commands=ran(ctx, NODE))
    if not command:
        return
    built = len(builds(NODE))
    made = ctl(*command.group(1).split(), "--memory", "96m")

    def switch(repo: Path) -> None:
        to = repo / "apps" / NODE / "paas.toml"
        to.write_text(re.sub(r"(?m)^# (?=\[bindings\.|\[release\]|service = |inject = |scheme = |command = )", "", to.read_text()))
    ci.commit(ctx, f"{NODE}: its database, and what brings it up to date", switch)
    end, got = time.time() + 900, (0, "")
    while time.time() < end and (got != (200, SAY) or len(builds(NODE)) == built):
        ctl("reconcile")
        ctl("autodeploy", "run", NODE)
        got = text(ctx, NODE)
        time.sleep(2)
    now = tomllib.loads((ctx.repo / "apps" / NODE / "paas.toml").read_text())
    check("later", made[0] == 0 and got == (200, SAY) and now["release"]["command"] == ["sequelize", "db:migrate"] and ran(ctx, NODE)[-1:] == ["done"]
          and len(builds(NODE)) == built + 1, made=made[1][-600:], page=got, file=now, commands=ran(ctx, NODE), builds=(built, len(builds(NODE))),
          status=fg.record(NODE), said=ctl("explain", NODE, "production")[1][-1500:])


def builds(app: str) -> list:
    return pctl.read_json(Path("/var/lib/paas-build/records") / f"{app}.json") or []


def go(ctx, owner: Owner) -> None:
    spec = samples.OTHER["go-templates"]
    _, _, a = owner.repository(GO, spec["files"])
    st = owner.launch(GO, a)
    pages = {path: text(ctx, GO, path) for path in spec["pages"]}
    check("beside", st.get("result") == "active" and all(pages[p][0] == 200 and what in pages[p][1] for p, what in spec["pages"].items()), status=st, pages=pages)


def drop(name: str) -> None:
    """A database service and its data. Without a backup of it, which this server may have no place for, no purge takes the data away."""
    kept = services.volumes_of(pctl, name)
    rc, said = ctl("service", "delete", name, "--confirm", name)
    if rc:
        print(f"{name} stays: {said[-300:]}", file=sys.stderr)
        return
    fg.sh("docker", "volume", "rm", *kept)


def away(ctx, conf: str | None) -> None:
    here = [a for a in APPS if (ctx.repo / "apps" / a).exists()]
    bases = [s["name"] for s in services.all_services(ctx) if s["name"] == BASE or s["name"].startswith(NODE)]
    ci.away(ctx, *here)
    for app in APPS:
        ctl("repo", "forget-key", app)
    for name in bases:
        drop(name)
    fg.put_back(conf)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--only", choices=(SITE, FLASK, NODE, GO), help="the checks of one app")
    only = ap.parse_args().only
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    os.umask(0o022)
    ctx, conf = pctl.Ctx(), None
    with tempfile.TemporaryDirectory(prefix="no-dockerfile-") as d:
        try:
            conf = fg.prepared()
            owner = Owner(ctx, fg.Forge(), Path(d))
            for app, part in ((SITE, site), (FLASK, flask), (NODE, notes), (GO, go)):
                if only not in (None, app):
                    continue
                try:
                    part(ctx, owner)
                except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
                    check("completed", False, app=app, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
                finally:
                    ci.away(ctx, app)                    # a small server has memory for one of them
        except Exception as e:  # noqa: BLE001 - as above
            check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
        finally:
            away(ctx, conf)
    failed = [r["check"] for r in ci.RESULTS if not r["ok"]]
    print(f"projects without a Dockerfile on an installed server: {len(ci.RESULTS) - len(failed)} of {len(ci.RESULTS)} passed"
          + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(ci.RESULTS) < (1 if only else CHECKS) else 0


if __name__ == "__main__":
    sys.exit(main())
