#!/usr/bin/env python3
"""`pctl export` against real PostgreSQL, a real Docker volume and a real git repository (L-SOVEREIGNTY).

    sudo python3 tests/realistic/export_e2e.py [--image REF]

A PostgreSQL service is laid out as `pctl service create postgres` lays it out (as tests/realistic/pitr_e2e.py does),
with a role, a database with settings and privileges of its own, and rows; a backed-up volume holds a file and a link to
/etc/passwd; a container writes to two others all the time, the first file always one step before the second; the state
repository holds a paas.toml. Then pctl's own export runs and each part is read back with ordinary tools only:

  manifest     every file listed with the right size and SHA-256; files 0600 and directories 0700
  sql          roles.sql, databases.sql and app.sql load into a new, empty PostgreSQL with psql, and the rows are all there
  database     its owner, encoding, settings, limits and privileges are the ones it had
  volume       tar gives back the file; the link is stored as a link to /etc/passwd, never its contents
  moment       the two volumes of the container that writes are of one moment, for which it stood still; it goes on
  no_pause     with --no-pause it never stands still, and the export says that these volumes are not of one moment
  state        `git clone state.bundle` gives the paas.toml
  sealed       the platform's own state is encrypted: `age -d` with the server's key and tar read it, and no key is anywhere in plain
  readme       README.md says where the data lives and that the keys are not inside
  checked      `--check` finds all as it was made, and names a file that was changed, one that is missing and one that was put in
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
BUSY, WRITER = ("paas.shop.production.first-export-e2e", "paas.shop.production.second-export-e2e"), "paas-export-e2e-writer"
# every fact of a database that is not in the database itself
FACTS = """SELECT d.datname, pg_get_userbyid(d.datdba), pg_encoding_to_char(d.encoding), d.datcollate, d.datctype, d.datconnlimit, d.datallowconn,
  (SELECT string_agg(coalesce(r.rolname, '-') || ':' || array_to_string(s.setconfig, ','), ';' ORDER BY r.rolname) FROM pg_db_role_setting s
   LEFT JOIN pg_roles r ON r.oid = s.setrole WHERE s.setdatabase = d.oid),
  (SELECT string_agg(a::text, ' ' ORDER BY a::text) FROM unnest(d.datacl) a) FROM pg_database d WHERE d.datname IN ('app', 'odd \"name') ORDER BY 1"""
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
    for c in (svc.container(NAME), "paas-export-e2e-restore", WRITER):
        sh("docker", "rm", "-f", "-v", c)
    for v in sh("docker", "volume", "ls", "-q", "--filter", f"label=paas.service-name={NAME}").stdout.split() + [VOL, *BUSY]:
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
                    f'domain = "example.test"\nmemory_budget = "4g"\nage_identity = "{tmp}/keys/host.agekey"\n')
    (tmp / "keys").mkdir(mode=0o700)
    key = tmp / "keys/host.agekey"
    sh("age-keygen", "-o", str(key), check=True)
    key.with_suffix(".recipient").write_text(sh("age-keygen", "-y", str(key), check=True).stdout)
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
        X = lambda sql, db="postgres": svc._exec(pctl, rec, f'SET search_path = "$user", public; {sql}', db=db)  # noqa: E731
        X('CREATE ROLE "app" LOGIN PASSWORD \'pw\'; CREATE DATABASE "app" OWNER "app";')
        X('SET ROLE "app"; CREATE TABLE t (id int PRIMARY KEY, body text); '
          'INSERT INTO t SELECT g, md5(g::text) FROM generate_series(1, 5000) g;', db="app")
        X('CREATE ROLE "reader" LOGIN PASSWORD \'pw2\'; CREATE DATABASE "odd ""name" OWNER "reader" CONNECTION LIMIT 7; '
          'ALTER DATABASE "app" SET statement_timeout = \'7s\'; ALTER ROLE "reader" IN DATABASE "app" SET search_path = \'a b\', public; '
          'REVOKE ALL ON DATABASE "app" FROM PUBLIC; GRANT CONNECT ON DATABASE "app" TO "reader"; GRANT CREATE ON DATABASE "odd ""name" TO "app" WITH GRANT OPTION;')
        want_facts = X(FACTS).replace("\t", "|")                    # as psql writes it by itself
        want_sum = X("SELECT sum(id)::text || ':' || count(*) FROM t", db="app").strip()

        # a backed-up volume with a file and a link out of it
        sh("docker", "volume", "create", "--label", "paas.backup=true", "--label", f"paas.service-name={NAME}", VOL, check=True)
        mp = json.loads(sh("docker", "volume", "inspect", VOL).stdout)[0]["Mountpoint"]
        Path(mp, "logo.svg").write_text("<svg/>")
        os.symlink("/etc/passwd", Path(mp, "escape"))

        # an app that writes to two volumes, first the one and then the other: at any one moment they are the same, or one apart
        for v in BUSY:
            sh("docker", "volume", "create", "--label", "paas.backup=true", "--label", f"paas.service-name={NAME}", v, check=True)
        sh("docker", "run", "-d", "--name", WRITER, "--network", "none", "-v", f"{BUSY[0]}:/a", "-v", f"{BUSY[1]}:/b", "--entrypoint", "sh", image, "-c",
           "n=0; while :; do n=$((n + 1)); echo $n > /a/$((n % 200)); echo $n > /a/.n; mv /a/.n /a/last; echo $n > /b/.n; mv /b/.n /b/last; done", check=True)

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
        check("manifest", res["ok"] and not bad and not loose and len(man["files"]) >= 6, files=len(man["files"]), mismatched=bad, failed=res["failed"],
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
        rd = sh("docker", "exec", "-i", "paas-export-e2e-restore", "psql", "-U", "postgres", "-q", "-v", "ON_ERROR_STOP=1", "-f", "-",
                input=(sd / "databases.sql").read_text())
        r2 = sh("docker", "exec", "-i", "paas-export-e2e-restore", "psql", "-U", "postgres", "-q", "-v", "ON_ERROR_STOP=1",
                "-d", "app", "-f", "-", input=(sd / "app.sql").read_text())
        got = sh("docker", "exec", "paas-export-e2e-restore", "psql", "-U", "postgres", "-d", "app", "-tAc",
                 "SELECT sum(id)::text || ':' || count(*) FROM t").stdout.strip()
        check("sql", r2.returncode == 0 and got == want_sum, want=want_sum, got=got,
              errors=(r2.stderr or "")[-200:] or None, roles_rc=r1.returncode)
        facts = sh("docker", "exec", "paas-export-e2e-restore", "psql", "-U", "postgres", "-tAc", FACTS).stdout.strip()
        check("database", rd.returncode == 0 and facts == want_facts.strip() and facts.count("\n") == 1, want=want_facts.strip(), got=facts,
              errors=(rd.stderr or "")[-200:] or None)

        with tarfile.open(out / "volumes" / f"{VOL}.tar") as tar:
            m = {x.name: x for x in tar.getmembers()}
            logo = tar.extractfile(m["./logo.svg"]).read().decode() if "./logo.svg" in m else None
            esc = m.get("./escape")
        check("volume", logo == "<svg/>" and esc is not None and esc.issym() and esc.linkname == "/etc/passwd",
              logo=logo, escape=(esc.issym(), esc.linkname, esc.size) if esc else None)

        def last(where: Path) -> list[int | str]:                  # "": just being written, zeros: it became shorter while it was read
            said = [sh("tar", "-xOf", str(where / "volumes" / f"{v}.tar"), "./last", check=True).stdout.strip() for v in BUSY]
            return [int(x) if x.isdigit() else x for x in said]

        def goes_on() -> bool:
            was = sh("docker", "exec", WRITER, "cat", "/b/last").stdout
            subprocess.run(["sleep", "0.5"])
            return sh("docker", "exec", WRITER, "cat", "/b/last").stdout != was
        m, two = [man["moments"].get(f"volumes/{v}.tar") for v in BUSY], last(out)
        check("moment", all(x and "at" in x for x in m) and m[0] == m[1] and all(isinstance(x, int) for x in two) and two[0] - two[1] in (0, 1) and 0 < res["paused_s"] < 5 and goes_on(),
              last=two, moments=m, paused_s=res["paused_s"])
        res2 = export.export(pctl, ctx, str(tmp / "out2"), pause_s=0)
        man2 = json.loads((tmp / "out2/manifest.json").read_text())
        mine, two = [x for x in res2["skipped"] if x.startswith(tuple(f"volumes/{v}.tar: " for v in BUSY))], last(tmp / "out2")
        named = [any(x.startswith(f"volumes/{v}.tar: ") and "last" in x for x in mine) for v in BUSY]
        check("no_pause", res2["ok"] and res2["paused_s"] == 0 and sum("not of one moment" in x for x in mine) == 2 and goes_on()
              and all(n or "\0" not in str(x) for n, x in zip(named, two)), left_out=mine[:6], last=two,
              moments=[man2["moments"].get(f"volumes/{v}.tar") for v in BUSY])

        cl = tmp / "clone"
        r = sh("git", "clone", "-q", str(out / "state.bundle"), str(cl))
        check("state", r.returncode == 0 and (cl / "paas.toml").read_text().startswith("[app]"), rc=r.returncode,
              error=(r.stderr or "")[-200:] or None)
        whole = next(out.glob("server/*state.tar.age"))
        plain = subprocess.run(["age", "-d", "-i", str(key), str(whole)], capture_output=True)
        listed = subprocess.run(["tar", "-t"], input=plain.stdout, capture_output=True, text=False)
        secret = key.read_text().splitlines()[-1].encode()
        found = [str(f) for f in out.rglob("*") if f.is_file() and secret in f.read_bytes()]
        check("sealed", plain.returncode == 0 and listed.returncode == 0 and b"active.json" in listed.stdout and secret.startswith(b"AGE-SECRET-KEY")
              and not found and whole.read_bytes()[:21] == b"age-encryption.org/v1", file=whole.name, entries=len(listed.stdout.splitlines()), in_plain=found)

        rd = (out / "README.md").read_text()
        check("readme", "Where this server's data lives" in rd and "not here" in rd and "Warm standby" in rd,
              chars=len(rd))

        said = {"as it was made": "ok" if export.check(out, key)["host"] else ""}
        sql, was = sd / "app.sql", (sd / "app.sql").read_bytes()

        def says(what: str) -> None:
            try:
                export.check(out, key)
                said[what] = "it was taken"
            except export.ExportError as e:
                said[what] = str(e)[-90:]
            sql.write_bytes(was)
        sql.write_bytes(was.replace(b"5000", b"5001", 1))
        says("changed")
        sql.unlink()
        says("missing")
        (out / "extra").write_text("x")
        says("added")
        (out / "extra").unlink()
        check("checked", said["as it was made"] == "ok" and said["changed"].endswith(f"services/{NAME}/app.sql is not what was written")
              and said["missing"].endswith(f"services/{NAME}/app.sql is missing") and said["added"].endswith("extra is not in its list"), said=said)
    finally:
        cleanup()
    return 0 if all(r["ok"] for r in RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
