#!/usr/bin/env python3
"""A whole Supabase plane, from its creation to its restore after a loss, with the real images and restic (R14-56).

    sudo python3 tests/realistic/supabase_plane_e2e.py [--quick] [--only crowded|parts|deleted|cut-off|exported]      only: created, used, backup and those checks

Up to 0.26 nothing ever ran a plane on a real engine: its backup, its drill and `service restore` were proved with a fake
one. The plane here is made by the platform's own functions with every optional part but egress, used through its public
API by two people, backed up into a restic repository of this test, lost and put back:

  created      every part answers under the plane's own certificate
  used         a person signs in and writes a row and a file; row level security keeps both from the other person and
               from a visitor; a Vault secret, a scheduled job and an Edge Function that reads the secret
  crowded      600 clients that ask for a file of 4 MB and do not read it, at the gateway and at the plane's own HTTPS end (R14-93), 40
               that read it as fast as it comes (R14-250), and one request of 7 MB to the data API, which is turned away (R14-94): no part
               is killed for its memory or comes near its limit, and the plane answers when they are gone. `most_mb`: what each part held
  imported     the plane as the source of `pctl service import`, into an empty one: people, rows, files, secret, job (held)
               and all that the project added are there, and the old password signs in
  backup       the nightly run holds the dumps, the files and the bundles
  drill        the backup passes the platform's own drill
  refuses      a restore over a plane that has its data is refused
  lost         containers, volumes and networks gone: every answer is the same as before, the old password and the
               access token given before the loss are still good, the next row gets the next number, a new person gets a
               profile (a trigger on Auth's table), and nothing the project added to the platform's schemas is missing
  exported     `pctl export` of it, then the plane, its records and the backups away: made again from the export and the server's key alone, every
               answer is the same as before; and what the Vault holds is nowhere in the export in plain
  lost-data    only the engine's data gone and the other parts still up: not started on nothing, and put back. Eight visitors have the
               app open meanwhile: once the restore is done every answer of the data API is good, and stays so, and no part had ended
               by itself before (R14-360)
  cut-off      a restore killed at several moments: never started on half, and the same command ends it, for those visitors as well
  files-gone   two files of Storage deleted on the disk: the next backup and the doctor say so, and they come back alone, from
               the backup before
  parts-gone   the volumes beside the database taken away, one part after the other and all at once: not started on empty ones,
               and put back with the database as it was; the Vault's secret is still readable
  parts-cut-off  that restore killed as soon as a volume is there, before it is full, and once in the start after it
  kept         deleted without --purge, back on the volume it kept
  purged       deleted with --purge, back from its backup with the same keys: what apps were built with still works
  key-lost     the Vault's root key gone with its sealed copy: said before anything is done, and the new key is kept
  half-made    a creation killed at several moments: the next reconcile takes away what is no plane yet, and the same
               command ends one that is
One line of JSON per check; exit 1 on any failure.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(ROOT / "tests/realistic"))
import making  # noqa: E402
import planeparts  # noqa: E402
import export  # noqa: E402
import pctl  # noqa: E402
import recovery  # noqa: E402
import service_restore_e2e as base  # noqa: E402  (its context, its checks and its Docker arguments for a machine without journald)
import services as svc  # noqa: E402
import supabase as sb  # noqa: E402
import supabase_own as own  # noqa: E402
import svcrestore  # noqa: E402

check, sh, refused = base.check, base.sh, base.refused
_run = pctl.run


def pulled(args, **kw):        # the other test pulls its images through a mirror and skips this step; a plane's come from their own registry
    a = list(args)
    if a[:2] == ["docker", "pull"] and sh("docker", "image", "inspect", a[-1]).returncode:
        sh(*a, check=True)
    return _run(a, **kw)


pctl.run = pulled
NAME = "restsb"
PARTS = ["auth", "rest", "storage", "functions", "gw", "tls"]
PASSWORD = "a long enough pass-phrase 1"
FILE = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 400
# As an app does it: the first part as `postgres`, the role of a project's migrations. The two lines after it are the
# superuser's: Supabase allowed such a setting once, and old projects still carry one.
SETUP = """
CREATE TABLE public.notes (id bigserial PRIMARY KEY, owner uuid NOT NULL DEFAULT auth.uid(), body text NOT NULL, stars int NOT NULL DEFAULT 1,
  status varchar(20) NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'read')), CHECK (stars BETWEEN 1 AND 5 AND body <> ''));
CREATE VIEW public.good_notes WITH (security_invoker = true) AS SELECT id, body FROM public.notes WHERE stars BETWEEN 1 AND 5 AND status IN ('new', 'read') AND body <> '';
ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY own ON public.notes USING (owner = auth.uid() AND stars BETWEEN 0 AND 9 AND status IN ('new', 'read')) WITH CHECK (owner = auth.uid());
GRANT SELECT, INSERT ON public.notes TO anon, authenticated; GRANT USAGE ON SEQUENCE public.notes_id_seq TO authenticated;
CREATE TABLE public.profiles (id uuid PRIMARY KEY REFERENCES auth.users ON DELETE CASCADE, email text);
CREATE FUNCTION public.new_person() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS
  'BEGIN INSERT INTO public.profiles VALUES (NEW.id, NEW.email); RETURN NEW; END';
CREATE TRIGGER on_auth_user_created AFTER INSERT ON auth.users FOR EACH ROW EXECUTE FUNCTION public.new_person();
CREATE TRIGGER switched_off AFTER UPDATE ON storage.objects FOR EACH ROW WHEN (NEW.name IN ('a', 'b')) EXECUTE FUNCTION public.new_person();
CREATE POLICY "own files" ON storage.objects FOR ALL TO authenticated USING (bucket_id = 'pics' AND owner = auth.uid()) WITH CHECK (bucket_id = 'pics' AND (storage.foldername(name))[1] = 'ada');
CREATE POLICY none ON storage.objects AS RESTRICTIVE FOR DELETE TO anon, authenticated USING (false);
CREATE FUNCTION public.on_ddl() RETURNS event_trigger LANGUAGE plpgsql AS 'BEGIN PERFORM 1; END';
CREATE EVENT TRIGGER watch_ddl ON ddl_command_end WHEN TAG IN ('CREATE TABLE', 'CREATE TABLE AS') EXECUTE FUNCTION public.on_ddl();
CREATE ROLE reporting NOLOGIN; GRANT USAGE ON SCHEMA storage TO reporting; GRANT SELECT ON storage.objects TO reporting; GRANT SELECT ON auth.users TO reporting;
GRANT SELECT (id, email) ON auth.users TO authenticated;
ALTER ROLE authenticated SET statement_timeout TO '9s'; ALTER ROLE anon RESET statement_timeout; ALTER ROLE authenticator SET pgrst.db_max_rows TO '500';
SELECT vault.create_secret('the secret of the plane', 'greeting');
CREATE EXTENSION IF NOT EXISTS pg_cron;
SELECT cron.schedule('tidy', '17 3 * * *', 'DELETE FROM public.notes WHERE false');
INSERT INTO storage.buckets (id, name, public) VALUES ('pics', 'pics', false);
"""
SETUP_OLD = """
ALTER DATABASE postgres SET "app.settings.region" TO 'somewhere, "quoted"';
CREATE FUNCTION auth.tenant() RETURNS text LANGUAGE sql STABLE AS $$ SELECT 'one'::text $$; ALTER FUNCTION auth.tenant() OWNER TO postgres;
CREATE POLICY tenant ON public.profiles USING (auth.tenant() = 'one'); ALTER TABLE storage.objects DISABLE TRIGGER switched_off;
"""


class Plane:
    """The plane as its users see it: HTTPS, its own certificate, a key and a person's token."""

    def __init__(self, ctx, name: str = NAME):
        self.ctx, self.name = ctx, name

    @property
    def svc(self) -> dict:
        return svc.load(self.ctx, self.name)

    def ask(self, method: str, path: str, key: str = "publishable_key", token: str | None = None, body=None, kind: str | None = None,
            how: tuple[str, ...] = ()) -> tuple[int, bytes]:
        s, keys = self.svc, sb.keys_of(svc, pctl, self.ctx, self.svc)
        with tempfile.NamedTemporaryFile("w", suffix=".crt") as ca, tempfile.NamedTemporaryFile() as data:
            ca.write(sb.ca_cert(svc, self.ctx, s))
            ca.flush()
            a = ["curl", "-sS", "-m", "30", "--noproxy", "*", "--cacert", ca.name, "-X", method, "-H", f"apikey: {keys[key]}", "-w", "\n%{http_code}", *how]
            if token:
                a += ["-H", f"Authorization: Bearer {token}"]
            if body is not None:
                data.write(body if isinstance(body, bytes) else json.dumps(body).encode())
                data.flush()
                a += ["-H", f"Content-Type: {kind or 'application/json'}", "-H", "Prefer: return=representation", "--data-binary", f"@{data.name}"]
            r = subprocess.run([*a, sb.api_url(s) + path], capture_output=True)
        if r.returncode:
            return 0, r.stderr[-200:]
        out, _, code = r.stdout.rpartition(b"\n")
        return int(code), out

    def json(self, *a, **k):
        code, out = self.ask(*a, **k)
        with contextlib.suppress(ValueError):
            return json.loads(out)
        return {"status": code, "said": out.decode(errors="replace")[:200]}

    def sign_in(self, who: str) -> str:
        return self.json("POST", "/auth/v1/token?grant_type=password", body={"email": who, "password": PASSWORD}).get("access_token", "")

    def sql(self, q: str, user: str = "supabase_admin") -> str:
        return sb.psql(pctl, self.svc["container"], q, user=user).stdout.strip()

    def added(self) -> list[str]:
        """What the project added to the platform's own schemas, as the statements that make it again."""
        return self.sql(f"SET search_path = pg_catalog; SELECT replace(x, chr(10), ' ') FROM ({own.section_sql(True)}) o ORDER BY 1").splitlines()

    def seen(self, tokens: dict) -> dict:
        """What the two people and a visitor get. The same before and after, or the plane did not come back."""
        pic = "/storage/v1/object/authenticated/pics/ada/me.png"
        fn = urllib.parse.quote("greet")
        return {"mine": self.json("GET", "/rest/v1/notes?select=id,body&order=id", token=tokens["ada"]),
                "other": self.json("GET", "/rest/v1/notes?select=id,body", token=tokens["bob"]),
                "visitor": self.json("GET", "/rest/v1/notes?select=id"),
                "file": self.ask("GET", pic, token=tokens["ada"]) == (200, FILE),
                "file_other": self.ask("GET", pic, token=tokens["bob"])[0],
                "secret": self.sql("SELECT decrypted_secret FROM vault.decrypted_secrets WHERE name = 'greeting'"),
                "job": self.sql("SELECT schedule || ' ' || command || ' ' || active FROM cron.job WHERE jobname = 'tidy'"),
                "function": self.json("GET", f"/functions/v1/{fn}", token=tokens["ada"]),
                "people": self.sql("SELECT count(*) FROM auth.users"),
                "profiles": self.sql("SELECT count(*) FROM public.profiles p JOIN auth.users u USING (id, email)"),
                "added": self.added()}


def differs(a: dict, b: dict) -> dict:
    return {k: [a[k], b[k]] if not (isinstance(a[k], list) and isinstance(b[k], list)) else [[x for x in a[k] if x not in b[k]], [x for x in b[k] if x not in a[k]]]
            for k in a if a[k] != b[k]}


def bundle(at: Path) -> Path:
    """An Edge Function as CI makes it: one eszip, no network."""
    d = at / "fn"
    (d / "greet").mkdir(parents=True)
    (d / "greet/index.ts").write_text('Deno.serve(() => Response.json({ says: Deno.env.get("GREETING") ?? "nothing" }))\n')
    d.chmod(0o777)                  # with userns-remap, root in the container is nobody special out here; the directory above is 0700
    r = sh("docker", "run", "--rm", "--network", "none", "-v", f"{d}:/w", sb.COMPONENTS["functions"]["image"], "bundle",
           "--entrypoint", "/w/greet/index.ts", "--output", "/w/greet.eszip")
    if not (d / "greet.eszip").exists():
        raise RuntimeError(f"edge-runtime bundle: {(r.stdout + r.stderr)[-600:]}")
    (d / "manifest.json").write_text(json.dumps({"greet": {"entrypoint": "file:///w/greet/index.ts", "env": {"GREETING": {"vault": "greeting"}}}}))
    return d


class Held(threading.Thread):
    """The most memory each part holds itself, in MB, and its limit. Not the pages of files it has read: those are the kernel's to give back."""
    def __init__(self, svc: dict) -> None:
        super().__init__(daemon=True)
        self.most, self.over, self.files, self.limit = {}, threading.Event(), {}, {}
        for part in PARTS:
            cid, _, limit = sh("docker", "inspect", "-f", "{{.Id}} {{.HostConfig.Memory}}", sb.cname(svc, part)).stdout.strip().partition(" ")
            self.limit[part] = int(limit or 0) >> 20
            self.files[part] = next((f for d in (f"system.slice/docker-{cid}.scope", f"docker/{cid}", f"memory/docker/{cid}")
                                     if (f := Path("/sys/fs/cgroup", d, "memory.stat")).exists()), None)

    def run(self) -> None:
        while not self.over.wait(0.2):
            for part, f in self.files.items():
                with contextlib.suppress(OSError, AttributeError):      # it was started again: under another directory, which the count of its starts shows
                    s = dict(x.split() for x in f.read_text().splitlines())
                    mb = (int(s.get("anon") or s.get("total_rss") or 0) + int(s.get("sock") or 0)) >> 20
                    self.most[part] = max(mb, self.most.get(part, 0))

    def __enter__(self) -> Held:
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.over.set()
        self.join()


class Visitors:
    """Eight people who have the app open: each asks the data API again a tenth of a second after its last answer, whatever happens to the plane."""

    def __init__(self, plane: Plane) -> None:
        s = plane.svc
        self.ask = urllib.request.Request(f"http://{sb.component_ip(s, 'gw')}:{sb.COMPONENTS['gw']['port']}/rest/v1/notes?select=id",
                                          headers={"apikey": sb.keys_of(svc, pctl, plane.ctx, s)["publishable_key"]})
        self.got, self.over = [], threading.Event()
        self.people = [threading.Thread(target=self.one, daemon=True) for _ in range(8)]

    def one(self) -> None:
        direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        while not self.over.wait(0.1):
            began = time.monotonic()
            try:
                with direct.open(self.ask, timeout=5) as r:
                    code = r.status
            except urllib.error.HTTPError as e:
                code = e.code
            except OSError:
                code = 0
            self.got.append((began, code))

    def __enter__(self) -> Visitors:
        for x in self.people:
            x.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.over.set()
        for x in self.people:
            x.join()

    def from_now(self, seconds: float) -> dict:
        """The answers from this moment on: how many of which kind, and when the last bad one came."""
        t0 = time.monotonic()
        time.sleep(seconds)
        since = sorted((round(at - t0, 1), code) for at, code in self.got if at >= t0)
        bad = [at for at, code in since if code != 200]
        return {"good": len(since) - len(bad), "bad": len(bad), **({"until": bad[-1], "codes": sorted({c for _, c in since})} if bad else {})}


def crowded(plane: Plane, token: str) -> None:
    s, big = plane.svc, "/storage/v1/object/authenticated/pics/ada/big.bin"
    up = plane.ask("POST", big.replace("/authenticated", ""), token=token, body=os.urandom(4 << 20), kind="application/octet-stream")[0]
    key = sb.keys_of(svc, pctl, plane.ctx, s)["publishable_key"]
    state = "{{.Name}} {{.RestartCount}} {{.State.OOMKilled}}"
    parts = [sb.cname(s, c) for c in PARTS]
    was, got = sh("docker", "inspect", "-f", state, *parts).stdout, {}
    with Held(s) as held:
        for name, part, secs, many, how in (("gw", "gw", 12, 600, ["slow"]), ("tls", "tls", 12, 600, ["slow", "tls"]), ("readers", "gw", 12, 40, []),
                                            ("gw again", "gw", 8, 600, ["slow"]), ("readers again", "gw", 8, 40, [])):
            r = sh(sys.executable, str(ROOT / "tests/tools/crowd.py"), str(secs), str(many), s["ip"], str(sb.COMPONENTS[part]["port"]), big, *how,
                   f"at={sb.component_ip(s, part)}", f"with=apikey: {key}", f"with=Authorization: Bearer {token}")
            got[name] = json.loads(r.stdout or "{}") or {"error": r.stderr[-200:]}
        rows = json.dumps([{"body": "x" * 8} for _ in range(330000)]).encode()        # 7 MB: more than the data API is given (R14-94)
        # over HTTP/1.1: curl 7.88 (Debian 12) loses an answer that comes before it has sent all, when it speaks HTTP/2
        large, said = plane.ask("POST", "/rest/v1/notes", token=token, body=rows, how=("--http1.1",))
        time.sleep(2)
    now, after = sh("docker", "inspect", "-f", state, *parts).stdout, plane.ask("GET", big, token=token)
    near = [p for p, mb in held.most.items() if held.limit[p] and mb > held.limit[p] * 0.95]
    check("crowded", up == 200 and now == was and not near and large == 413 and after[0] == 200 and len(after[1]) == 4 << 20
          and all(g.get("most", 0) > (39 if "readers" in n else 120) for n, g in got.items())
          and all(set(got[n]["answers"]) == {"200"} for n in ("readers", "readers again")),
          crowds=got, parts=now.split("\n"), most_mb={p: [held.most.get(p), held.limit[p]] for p in PARTS}, upload=up, large=large,
          said=said[-200:].decode(errors="replace") if large != 413 else "", after=after[0])


def killed(after: float, fn, *a, when=lambda: False, **k) -> bool:
    """`fn` in a process of its own, killed with everything it started, after that time or as soon as `when`. False: it had ended before."""
    pid = os.fork()
    if pid == 0:
        os.setsid()
        with contextlib.suppress(BaseException):
            fn(*a, **k)
        os._exit(0)
    end = time.monotonic() + after
    while time.monotonic() < end and not when():
        if os.waitpid(pid, os.WNOHANG)[0]:
            return False
        time.sleep(0.05)
    os.killpg(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    return True


def points(n: int, whole: float) -> list[float]:
    return [round(whole * (i + 0.5) / n, 1) for i in range(n)]


def of_plane(name: str = NAME) -> set[str]:
    out = {f"container {x}" for x in sh("docker", "ps", "-a", "--format", "{{.Names}}").stdout.split()}
    out |= {f"volume {x}" for x in sh("docker", "volume", "ls", "-q").stdout.split()}
    out |= {f"network {x}" for x in sh("docker", "network", "ls", "--format", "{{.Name}}").stdout.split()}
    return {x for x in out if name in x}


def gone(ctx) -> None:
    for c in sh("docker", "ps", "-a", "--format", "{{.Names}}").stdout.split():
        if NAME in c:
            sh("docker", "rm", "-f", c)
    for x in sorted(of_plane()):
        kind, name = x.split()
        sh("docker", kind, "rm", name)


def make(ctx) -> dict:
    return svc.create(pctl, ctx, "supabase", NAME, memory="1536m", components=PARTS)


def restore(ctx, **k) -> dict:
    return svcrestore.restore(svc, pctl, ctx, NAME, **k)


def imported(ctx, plane: Plane, before: dict) -> None:
    two = Plane(ctx, f"{NAME}-two")
    svc.create(pctl, ctx, "supabase", two.name, memory="1024m", components=["auth", "rest", "storage", "gw", "tls"])
    s, keys = plane.svc, sb.keys_of(svc, pctl, ctx, plane.svc)
    url = f"postgresql://postgres:{urllib.parse.quote(sb.role_password(svc, pctl, ctx, s, 'postgres'))}@{s['ip']}:5432/postgres?sslmode=disable"
    api = {"url": f"http://{sb.component_ip(s, 'gw')}:{sb.COMPONENTS['gw']['port']}", "key": keys["secret_key"]}
    r = sb.import_hosted(svc, pctl, ctx, two.svc, url, network=s["network"], source_api=api)
    tokens = {w: two.sign_in(f"{w}@example.test") for w in ("ada", "bob")}
    after = two.seen(tokens)
    same = [k for k in before if k != "function"]           # its bundles are deployed, not imported
    check("imported", r["ok"] and all(tokens.values()) and r["jobs"]["held"] and {k: after[k] for k in same} == {k: before[k] for k in same},
          seconds=r.get("seconds"), differs=differs({k: before[k] for k in same}, after), report=None if r["ok"] else r)
    for x in of_plane(two.name):
        if x.startswith("container"):
            sh("docker", "rm", "-f", x.split()[1])
    for x in of_plane(two.name):
        sh("docker", *x.split()[:1], "rm", x.split()[1])
    for x in (svc.state_dir(ctx) / two.name, svc.secret_dir(ctx) / two.name):
        shutil.rmtree(x, ignore_errors=True)


def without(plane: Plane, *parts: str) -> None:
    """Somebody took volumes away; Docker lets go of one only when no container has it."""
    for c in sh("docker", "ps", "-a", "--format", "{{.Names}}").stdout.split():
        if c.startswith(plane.svc["container"]):
            sh("docker", "rm", "-f", c)
    for x in parts:
        sh("docker", "volume", "rm", sb.volumes(plane.svc)[x], check=True)


def parts_gone(ctx, plane: Plane, tokens: dict, before: dict, quick: bool) -> None:
    """The database is there, and something beside it is not (R14-61)."""
    odd = "ada/a*b $HOME (1)?.png"                  # a wildcard, a variable: restic's patterns know both
    up = plane.ask("POST", f"/storage/v1/object/pics/{urllib.parse.quote(odd)}", token=tokens["ada"], body=FILE, kind="image/png")
    svc.backup(pctl, ctx, NAME)
    root = sb.storage_root(pctl, plane.svc)
    rows = {o["name"]: o for o in planeparts._listed(sb, plane.svc["container"])}
    for name in (odd, "ada/me.png"):
        (root / sb.object_relpath(rows[name])).unlink()
    svc.backup(pctl, ctx, NAME)                     # the newest backup has neither: they come from the one before
    said = planeparts.finding(plane.svc)
    lost = plane.seen(tokens)["file"]
    r = restore(ctx)
    got = plane.ask("GET", f"/storage/v1/object/authenticated/pics/{urllib.parse.quote(odd)}", token=tokens["ada"])
    after = plane.seen(tokens)
    check("files-gone", up[0] == 200 and bool(said) and said["title"].startswith("2 file(s)") and not lost and r["ok"] and r["files"] == 2 and got == (200, FILE)
          and after == before and not planeparts.finding(plane.svc), said=said and said["title"], restored=r.get("files"), differs=differs(before, after))
    svc.backup(pctl, ctx, NAME)

    for parts in (("config",), ("storage",), ("functions", "tls"), ("config", "storage", "functions", "tls")):
        without(plane, *parts)
        why = refused(svc.start, pctl, ctx, NAME)
        made = [x for x in parts if sh("docker", "volume", "inspect", sb.volumes(plane.svc)[x]).returncode == 0]
        r = restore(ctx)
        after = plane.seen(tokens)
        check("parts-gone", f"pctl service restore {NAME}" in why and not made and r["ok"] and after == before, parts=parts, said=why[:200], made=made,
              brought_back=r.get("brought_back"), seconds=r["seconds"], to_know=r.get("to_know"), differs=differs(before, after))
    # killed at the moment the volume is there and before all of them are whole: what a clock does not hit
    for n, part in enumerate(("storage", "functions") if quick else ("config", "storage", "functions", "tls")):
        without(plane, "config", "storage", "functions", "tls")
        vol = sb.volumes(plane.svc)[part]
        cut = killed(120, restore, ctx, when=lambda v=vol: sh("docker", "volume", "inspect", v).returncode == 0)
        half = making.unfinished(ctx, "parts", NAME)
        why = refused(svc.start, pctl, ctx, NAME)
        if n % 2:                                    # with and without the pass that cleans up after a kill
            making.sweep(pctl, ctx)
        r = restore(ctx)
        after = plane.seen(tokens)
        check("parts-cut-off", cut and bool(half) and f"pctl service restore {NAME}" in why and r["ok"] and after == before, at=part, killed=cut, half=bool(half),
              said=why[:160], brought_back=r.get("brought_back"), differs=differs(before, after))
    without(plane, "config", "storage", "functions", "tls")
    cut = killed(120, restore, ctx, when=lambda: sh("docker", "container", "inspect", plane.svc["container"]).returncode == 0)    # every part whole: the start is cut off
    ok = not planeparts.gone(sb, pctl, ctx, plane.svc) and bool(svc.start(pctl, ctx, NAME, wait=180))
    after = plane.seen(tokens)
    check("parts-cut-off", cut and ok and after == before, at="start", killed=cut, differs=differs(before, after))


def exported(ctx, tmp: Path, plane: Plane, tokens: dict, before: dict) -> None:
    """What an owner takes along who leaves, and all that a new server has when the backups are gone too."""
    if not ctx.repo.exists():
        me = ["-c", "user.name=e2e", "-c", "user.email=e2e@example.test", "-c", "commit.gpgsign=false"]
        sh("git", "init", "-q", str(ctx.repo), check=True)
        sh("git", "-C", str(ctx.repo), *me, "commit", "-q", "--allow-empty", "-m", "state", check=True)
    out, key = tmp / "export", Path(ctx.p["age_identity"])
    res = export.export(pctl, ctx, str(out))
    files = [f for f in out.rglob("*") if f.is_file()]
    said = [str(f.relative_to(out)) for f in files if before["secret"].encode() in f.read_bytes()]
    vault = subprocess.run(["age", "-d", "-i", str(key), str(out / "services" / NAME / "vault.sql.age")], capture_output=True).stdout
    info = export.check(out, key)
    gone(ctx)
    shutil.rmtree(ctx.state)
    away = Path(ctx.p["backup_env"]).rename(tmp / "backup.env.away")
    ctx.repository = f"export:{out}"
    try:
        env = pctl.backup_env(ctx)
        pt = recovery.stored(pctl, ctx, env)[0]
        ctx.state.mkdir()
        pctl.run(["restic", "restore", f"{pt['files']['snapshot']}:{ctx.state}", "--target", str(ctx.state)], env=env)
        ctx.dumps_here = pt["dumps_here"]
        r = restore(ctx)
    finally:
        del ctx.repository
        ctx.dumps_here = None
        away.rename(ctx.p["backup_env"])
    after, again = plane.seen(tokens), plane.sign_in("ada@example.test")
    check("exported", res["ok"] and not said and before["secret"].encode() in vault and r["ok"] and after == before and bool(again), failed=res["failed"], in_plain=said,
          files=sorted(str(f.relative_to(out)) for f in files if NAME in str(f)), listed=len(info["files"]), seconds=[res["seconds"], r["seconds"]],
          to_know=r.get("to_know"), differs=differs(before, after))


def key_lost(ctx, plane: Plane) -> None:
    """The Vault's root key gone, and its sealed copy too: nobody can bring it back. The plane may go on with a new one, and that
    one is kept: it comes back after the next loss."""
    (svc.secret_dir(ctx) / NAME / "pgsodium_root.key.age").unlink()
    without(plane, "config")
    why = refused(restore, ctx)
    r = restore(ctx, accept_differences=True)
    plane.sql("DELETE FROM vault.secrets; SELECT vault.create_secret('a later secret', 'later')")
    without(plane, "config")
    again = restore(ctx)
    got = plane.sql("SELECT decrypted_secret FROM vault.decrypted_secrets WHERE name = 'later'")
    check("key-lost", "--accept-differences" in why and "no secret in the Vault can be read again" in why and r["ok"] and not r["brought_back"] and again["brought_back"]
          and got == "a later secret", said=why[:200], secret=got)


def deleted(ctx, plane: Plane, tokens: dict, before: dict) -> None:
    svc.delete(pctl, ctx, NAME, NAME)
    r = restore(ctx, kept=True)
    after = plane.seen(tokens)
    check("kept", r["ok"] and after == before, volume=r["volume"], differs=differs(before, after))

    svc.backup(pctl, ctx, NAME)
    before, volumes = plane.seen(tokens), {plane.svc["volume"], *sb.volumes(plane.svc).values()}
    svc.delete(pctl, ctx, NAME, NAME, purge=True)
    none = all(sh("docker", "volume", "inspect", v).returncode for v in volumes)
    r = restore(ctx)
    after = plane.seen(tokens)
    check("purged", none and r["ok"] and after == before, seconds=r["seconds"], to_know=r.get("to_know"), differs=differs(before, after))


def ending(ctx, plane: Plane, quick: bool) -> None:
    key_lost(ctx, plane)

    def never_was() -> None:
        gone(ctx)
        for x in (svc.state_dir(ctx) / NAME, svc.secret_dir(ctx) / NAME):
            shutil.rmtree(x, ignore_errors=True)
        making.done(ctx, "create", NAME)
    never_was()
    t0 = time.monotonic()
    make(ctx)
    whole = time.monotonic() - t0
    for at in points(2 if quick else 6, whole):
        never_was()
        cut = killed(at, make, ctx)
        record = (svc.state_dir(ctx) / NAME / "service.json").exists()
        making.sweep(pctl, ctx)
        left = of_plane()
        ok = bool(left) if record else not left
        if record:
            if making.unfinished(ctx, "create", NAME):
                make(ctx)
            code, said = plane.ask("GET", "/auth/v1/health")
            ok = code == 200
        check("half-made", ok, after=at, killed=cut, a_plane=record, left=sorted(left) if not record else len(left))
    never_was()


def run(ctx, tmp: Path, quick: bool, only: str = "") -> None:
    plane = Plane(ctx)
    t0 = time.monotonic()
    make(ctx)
    h = plane.ask("GET", "/auth/v1/health")
    check("created", h[0] == 200 and svc.health(pctl, ctx, NAME).get("ok") is not False, seconds=round(time.monotonic() - t0), health=h[1].decode()[:120])

    plane.sql(SETUP, user="postgres")
    plane.sql(SETUP_OLD)
    for who in ("ada@example.test", "bob@example.test"):
        plane.json("POST", "/auth/v1/admin/users", key="secret_key", body={"email": who, "password": PASSWORD, "email_confirm": True})
    tokens = {w: plane.sign_in(f"{w}@example.test") for w in ("ada", "bob")}
    wrote = plane.json("POST", "/rest/v1/notes", token=tokens["ada"], body={"body": "first"})
    up = plane.ask("POST", "/storage/v1/object/pics/ada/me.png", token=tokens["ada"], body=FILE, kind="image/png")
    d = bundle(tmp)
    fns = svc.functions_deploy(pctl, ctx, NAME, d / "manifest.json", d)
    before = plane.seen(tokens)
    want = {"mine": [{"id": 1, "body": "first"}], "other": [], "visitor": [], "file": True, "secret": "the secret of the plane",
            "job": "17 3 * * * DELETE FROM public.notes WHERE false true", "function": {"says": "the secret of the plane"}, "people": "2", "profiles": "2"}
    check("used", all(tokens.values()) and fns["ok"] and before["file_other"] in (400, 403, 404) and {k: before[k] for k in want} == want,
          wrote=wrote, upload=up[0], seen=before)
    if only in ("", "crowded"):
        crowded(plane, tokens["ada"])
    if only == "crowded":
        return

    if not only:
        imported(ctx, plane, before)
    snap = pctl.backup_run(ctx)["snapshot"]
    man = svc.last_backup_manifest(ctx, NAME)
    item = man["items"][0]
    check("backup", item["consistent"] and (item["files"] or {}).get("snapshot") and set(item["parts"]) == {k for k, _ in sb.DUMPS}, tables=len(item["tables"]))
    if only == "parts":
        parts_gone(ctx, plane, tokens, before, quick)
        return key_lost(ctx, plane)
    if only == "exported":
        return exported(ctx, tmp, plane, tokens, before)
    if only == "deleted":
        deleted(ctx, plane, tokens, before)
        return ending(ctx, plane, quick)
    if only == "cut-off":
        return engine_gone(ctx, plane, tokens, before, quick)
    dr = svc.drill(pctl, ctx, NAME)
    check("drill", dr["ok"], result=None if dr["ok"] else dr, seconds=dr.get("seconds"))
    check("refuses", "never writes over data" in (why := refused(restore, ctx)), said=why[:160])

    gone(ctx)
    shutil.rmtree(ctx.state)
    pctl.run(["restic", "restore", snap, "--include", str(ctx.state), "--target", "/"], env=pctl.backup_env(ctx))
    r = restore(ctx)
    after = plane.seen(tokens)
    again = plane.sign_in("ada@example.test")
    nxt = plane.json("POST", "/rest/v1/notes", token=again, body={"body": "after the loss"})
    plane.json("POST", "/auth/v1/admin/users", key="secret_key", body={"email": "eve@example.test", "password": PASSWORD, "email_confirm": True})
    late = plane.sql("SELECT count(*) FROM public.profiles WHERE email = 'eve@example.test'")
    check("lost", r["ok"] and after == before and bool(again) and isinstance(nxt, list) and nxt[0]["id"] > 1 and late == "1", seconds=r["seconds"],
          again=bool(again), next=nxt, new_person_has_a_profile=late, to_know=r.get("to_know"),
          differs=differs(before, after), checks=None if r["ok"] else r["checks"])
    svc.backup(pctl, ctx, NAME)
    before = plane.seen(tokens)
    exported(ctx, tmp, plane, tokens, before)
    engine_gone(ctx, plane, tokens, before, quick)

    parts_gone(ctx, plane, tokens, before, quick)

    deleted(ctx, plane, tokens, before)
    ending(ctx, plane, quick)


def engine_gone(ctx, plane: Plane, tokens: dict, before: dict, quick: bool) -> None:
    """Lost under the other parts, which run on: put back at once, and by a restore that is cut off."""
    def starts() -> dict[str, str]:
        return {part: sh("docker", "inspect", "-f", "{{.RestartCount}}", sb.cname(plane.svc, part)).stdout.strip() for part in PARTS}

    def put_back() -> tuple[dict, dict]:
        was = starts()
        with Visitors(plane) as v:
            r, got = restore(ctx), v.from_now(5)
        ended = [part for part, n in starts().items() if n != was[part]]
        return r, {**got, "ended": ended, "fine": not got["bad"] and not ended}

    sh("docker", "rm", "-f", plane.svc["container"])
    sh("docker", "volume", "rm", plane.svc["volume"])
    why = refused(svc.start, pctl, ctx, NAME)
    none = sh("docker", "volume", "inspect", plane.svc["volume"]).returncode != 0
    r, open_app = put_back()
    after = plane.seen(tokens)
    check("lost-data", "restore" in why and none and r["ok"] and after == before and open_app["fine"], said=why[:200], visitors=open_app,
          seconds=r["seconds"], differs=differs(before, after), data_api=None if open_app["fine"] else log_of(plane, "rest"))

    for at in points(2 if quick else 6, r["seconds"]):
        sh("docker", "rm", "-f", plane.svc["container"])
        sh("docker", "volume", "rm", plane.svc["volume"])
        cut = killed(at, restore, ctx)
        note = svcrestore.unfinished(ctx, NAME)
        why = refused(svc.start, pctl, ctx, NAME) if note and not note.get("whole") else "cut off"
        # without a note it had ended, or had not begun
        r2, open_app = put_back() if note or cut and svcrestore.lost(pctl, plane.svc) else ({"ok": True}, {"fine": True})
        after = plane.seen(tokens)
        ok = "cut off" in why and r2["ok"] and after == before and open_app["fine"] and not svcrestore.unfinished(ctx, NAME)
        check("cut-off", ok, after=at, killed=cut, note=note and bool(note.get("whole")), said=why[:120], visitors=open_app,
              differs=differs(before, after), data_api=None if ok else log_of(plane, "rest"))


def log_of(plane: Plane, part: str) -> str:
    r = sh("docker", "logs", "--timestamps", "--tail", "40", sb.cname(plane.svc, part))
    return (r.stdout + r.stderr)[-3000:]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--quick", action="store_true", help="two kills of each kind in place of six")
    ap.add_argument("--only", choices=["crowded", "parts", "deleted", "cut-off", "exported"], default="",
                    help="only what is about many clients, the volumes beside the database, a deleted plane, a restore of the engine's data that is cut off, or an export")
    a = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("run as root (Docker volumes, restic)")
    with tempfile.TemporaryDirectory(prefix="paas-plane-e2e-") as t, base.alone(NAME):
        ctx = base.context(Path(t))
        try:
            gone(ctx)
            run(ctx, Path(t), a.quick, a.only)
        finally:
            gone(ctx)
    bad = [r["check"] for r in base.RESULTS if not r["ok"]]
    print(json.dumps({"passed": len(base.RESULTS) - len(bad), "failed": bad}))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
