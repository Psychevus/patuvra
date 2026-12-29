#!/usr/bin/env python3
"""`pctl export` against real PostgreSQL, a real Docker volume and a real git repository (L-SOVEREIGNTY).

    sudo python3 tests/realistic/export_e2e.py [--image REF]

A PostgreSQL service is laid out as `pctl service create postgres` lays it out (as tests/realistic/pitr_e2e.py does),
with a role, a database and rows; a backed-up volume holds a file and a link to /etc/passwd; the state repository
holds a paas.toml. Then pctl's own export runs and each part is read back with ordinary tools only:

  manifest     every file listed with the right size and SHA-256; files 0600 and directories 0700
  sql          roles.sql and app.sql load into a new, empty PostgreSQL with psql, and the rows are all there
  volume       tar gives back the file; the link is stored as a link to /etc/passwd, never its contents
  state        `git clone state.bundle` gives the paas.toml
  readme       README.md says where the data lives and that the keys are not inside
  refusals     an existing directory and a relative path are refused before anything is written
One line of JSON per check; exit 1 on any failure.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import pctl  # noqa: E402
import export  # noqa: E402
import services as svc  # noqa: E402

NAME, VOL = "expdb", "paas.shop.production.media-export-e2e"
RESULTS: list[dict] = []
_real_run = pctl.run


def run(args, **kw):            # json-file instead of journald (no journald in a container); nothing else changes
    a = list(args)
    if a[:2] == ["docker", "run"] and "--log-driver" in a:
        i = a.index("--log-driver")
        a[i + 1] = "json-file"
        if "--log-opt" in a:
            j = a.index("--log-opt")
            del a[j:j + 2]
    return _real_run(a, **kw)


pctl.run = run


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1], default=str), flush=True)


def sh(*a, **k):
    return subprocess.run(list(a), capture_output=True, text=True, **k)


def cleanup():
    for c in (svc.container(NAME), "paas-export-e2e-restore"):
        sh("docker", "rm", "-f", "-v", c)
    for v in sh("docker", "volume", "ls", "-q", "--filter", f"label=paas.service-name={NAME}").stdout.split() + [VOL]:
        sh("docker", "volume", "rm", "-f", v)
    sh("docker", "network", "rm", f"paas-svc-{NAME}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default="mirror.gcr.io/library/postgres:17-alpine")
    a = ap.parse_args()
    if sh("docker", "image", "inspect", a.image).returncode:
        sh("docker", "pull", "-q", a.image, check=True)
    names = json.loads(sh("docker", "image", "inspect", a.image, "--format", "{{json .RepoDigests}}", check=True).stdout)
    digest = next(n for n in names if n.startswith(re.split("[:@]", a.image)[0] + "@"))       # not the name that an import gave it in the server's own registry
    svc.IMAGE_REPOS["postgres"] = digest.split("@")[0]
    image = a.image if "@" in a.image else f"{a.image}@{digest.split('@')[1]}"
    tmp = Path(tempfile.mkdtemp(prefix="paas-export-e2e-"))
    conf = tmp / "platform.toml"
    conf.write_text(f'[platform]\nstate_dir = "{tmp}/state"\nrun_dir = "{tmp}/run"\nrepo_dir = "{tmp}/repo"\n'
                    'domain = "example.test"\nmemory_budget = "4g"\n')
    ctx = pctl.Ctx(conf)
    ctx.event = lambda kind, **kv: None
    cleanup()
    cat = svc.CATALOG["postgres"]
    subnet = "172.30.204.0/24"
    rec = {"name": NAME, "kind": "postgres", "image": image, "version": cat["version"], "major": cat["major"],
           "memory": "512m", "cpus": 1.0, "network": f"paas-svc-{NAME}", "subnet": subnet, "ip": "172.30.204.10",
           "volume": f"paas-svc-{NAME}-data", "container": svc.container(NAME), "protected": True, "created": pctl.iso(),
           "by": "e2e", "databases": {}, "mode": "store"}
    try:
        # the service, as `pctl service create postgres` makes it
        labels = ["--label", "paas.platform=true", "--label", "paas.stateful=postgres", "--label", f"paas.service-name={NAME}"]
        sh("docker", "network", "create", "--internal", "--subnet", subnet, *labels, rec["network"], check=True)
        sh("docker", "volume", "create", *labels, rec["volume"], check=True)
        sh("docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "-v",
           f"{rec['volume']}:/d", "--entrypoint", "chown", image, "70:70", "/d", check=True)
        init = ("set -e; initdb -D /var/lib/postgresql/data -U postgres --auth-local=trust --auth-host=scram-sha-256 "
                "--pwfile=/dev/stdin -E UTF8 --no-locale >/dev/null; "
                "printf '%s' \"$HBA\" > /var/lib/postgresql/data/pg_hba.conf")
        sh("docker", "run", "--rm", "-i", "--network", "none", "--user", "70:70", "--cap-drop", "ALL", "-e",
           f"HBA={svc.PG_HBA}", "-v", f"{rec['volume']}:{cat['data']}", "--entrypoint", "sh", image, "-c", init,
           input="adminpw\n", check=True)
        svc.save(pctl, ctx, rec)
        svc.start(pctl, ctx, NAME)
        X = lambda sql, db="postgres": svc._exec(pctl, rec, sql, db=db)  # noqa: E731
        X('CREATE ROLE "app" LOGIN PASSWORD \'pw\'; CREATE DATABASE "app" OWNER "app";')
        X('SET ROLE "app"; CREATE TABLE t (id int PRIMARY KEY, body text); '
          'INSERT INTO t SELECT g, md5(g::text) FROM generate_series(1, 5000) g;', db="app")
        want_sum = X("SELECT sum(id)::text || ':' || count(*) FROM t", db="app").strip()

        # a backed-up volume with a file and a link out of it
        sh("docker", "volume", "create", "--label", "paas.backup=true", "--label", f"paas.service-name={NAME}", VOL, check=True)
        mp = json.loads(sh("docker", "volume", "inspect", VOL).stdout)[0]["Mountpoint"]
        Path(mp, "logo.svg").write_text("<svg/>")
        os.symlink("/etc/passwd", Path(mp, "escape"))

        # the state repository and one environment
        repo = tmp / "repo"
        repo.mkdir()
        sh("git", "-C", str(repo), "init", "-q", check=True)
        (repo / "paas.toml").write_text('[app]\nname = "shop"\n')
        sh("git", "-C", str(repo), "-c", "user.name=e2e", "-c", "user.email=e2e@example.test", "add", "paas.toml", check=True)
        sh("git", "-C", str(repo), "-c", "user.name=e2e", "-c", "user.email=e2e@example.test", "commit", "-qm", "state", check=True)
        # a release whose id is the digest of what it is (since 0.24 root checks a stored release against its id)
        spec = {"render": pctl.RENDER_VERSION, "app": "shop", "env": "production"}
        rid = hashlib.sha256(pctl.canonical(spec).encode()).hexdigest()
        spec.update(release=rid, project=f"shop-production-{rid[:12]}")
        ed = ctx.env_dir("shop", "production")
        (ed / "releases" / rid).mkdir(parents=True)
        (ed / "active.json").write_text(json.dumps({"release": rid, "project": spec["project"]}))
        (ctx.release_dir("shop", "production", rid) / "spec.json").write_text(json.dumps(spec))

        # refusals first: nothing may be written
        taken = tmp / "taken"
        taken.mkdir()
        refusals = {}
        for label, target in (("exists", str(taken)), ("relative", "rel/out")):
            try:
                export.export(pctl, ctx, target)
                refusals[label] = "accepted"
            except export.ExportError as e:
                refusals[label] = str(e)[:80]
        check("refusals", all(v != "accepted" for v in refusals.values()) and not any(taken.iterdir()), got=refusals)

        out = tmp / "out"
        res = export.export(pctl, ctx, str(out))
        man = json.loads((out / "manifest.json").read_text())
        bad = [f["path"] for f in man["files"]
               if hashlib.sha256((out / f["path"]).read_bytes()).hexdigest() != f["sha256"]
               or (out / f["path"]).stat().st_size != f["bytes"]]
        modes = {str(x.relative_to(out)): oct(stat.S_IMODE(x.lstat().st_mode)) for x in [out, *out.rglob("*")]}
        loose = {k: v for k, v in modes.items() if v not in ("0o600", "0o700")}
        check("manifest", not bad and not loose and len(man["files"]) >= 6, files=len(man["files"]), mismatched=bad,
              loose_modes=loose, result={k: res[k] for k in ("environments", "databases", "volumes")})

        # the dump, read back by a new PostgreSQL with nothing but psql
        sh("docker", "run", "-d", "--name", "paas-export-e2e-restore", "--network", "none", "-e",
           "POSTGRES_HOST_AUTH_METHOD=trust", image, check=True)
        for _ in range(60):
            if sh("docker", "exec", "paas-export-e2e-restore", "pg_isready", "-U", "postgres").returncode == 0:
                break
            subprocess.run(["sleep", "1"])
        subprocess.run(["sleep", "2"])
        sd = out / "services" / NAME
        r1 = sh("docker", "exec", "-i", "paas-export-e2e-restore", "psql", "-U", "postgres", "-q", "-f", "-",
                input=(sd / "roles.sql").read_text())
        sh("docker", "exec", "paas-export-e2e-restore", "createdb", "-U", "postgres", "-O", "app", "app")
        r2 = sh("docker", "exec", "-i", "paas-export-e2e-restore", "psql", "-U", "postgres", "-q", "-v", "ON_ERROR_STOP=1",
                "-d", "app", "-f", "-", input=(sd / "app.sql").read_text())
        got = sh("docker", "exec", "paas-export-e2e-restore", "psql", "-U", "postgres", "-d", "app", "-tAc",
                 "SELECT sum(id)::text || ':' || count(*) FROM t").stdout.strip()
        check("sql", r2.returncode == 0 and got == want_sum, want=want_sum, got=got,
              errors=(r2.stderr or "")[-200:] or None, roles_rc=r1.returncode)

        with tarfile.open(out / "volumes" / f"{VOL}.tar") as tar:
            m = {x.name: x for x in tar.getmembers()}
            logo = tar.extractfile(m["./logo.svg"]).read().decode() if "./logo.svg" in m else None
            esc = m.get("./escape")
        check("volume", logo == "<svg/>" and esc is not None and esc.issym() and esc.linkname == "/etc/passwd",
              logo=logo, escape=(esc.issym(), esc.linkname, esc.size) if esc else None)

        cl = tmp / "clone"
        r = sh("git", "clone", "-q", str(out / "state.bundle"), str(cl))
        check("state", r.returncode == 0 and (cl / "paas.toml").read_text().startswith("[app]"), rc=r.returncode,
              error=(r.stderr or "")[-200:] or None)
        rd = (out / "README.md").read_text()
        check("readme", "Where this server's data lives" in rd and "not here" in rd and "Warm standby" in rd,
              chars=len(rd))
    finally:
        cleanup()
    return 0 if all(r["ok"] for r in RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
