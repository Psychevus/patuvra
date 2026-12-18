"""Compose import: a Docker Compose file becomes one app under the platform's policy, with its images copied and pinned."""
import gzip
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.error
from email.message import Message
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
sys.modules.setdefault("pctl", pctl)
spec.loader.exec_module(pctl)
import composeimport as ci  # noqa: E402
import images  # noqa: E402

GHOST = """
services:
  ghost:
    image: ghost:5-alpine
    restart: always
    ports: ["8080:2368"]
    environment:
      database__client: mysql
      database__connection__host: my-db
      database__connection__password: ${DB_PASSWORD:-example}
      url: ${GHOST_URL:-http://localhost:8080}
    volumes:
      - ./content:/var/lib/ghost/content
    depends_on: [my-db]
  my-db:
    image: mysql:8.0
    environment:
      MYSQL_ROOT_PASSWORD: ${DB_PASSWORD}
      MONEY: "$$5"
    volumes: ["db:/var/lib/mysql"]
    healthcheck:
      test: ["CMD", "mysqladmin", "ping"]
      interval: 2s
volumes:
  db:
"""


def compose_cli():
    try:
        return subprocess.run(["docker", "compose", "version"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def direct(cmd, src, extra_env=None):
    """The sandbox runs this as 'nobody' with no network on a server; here docker compose only reads a file."""
    env = {**(extra_env or {}), "PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": "/nonexistent"}
    p = subprocess.run(cmd, cwd=src, env=env, capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        raise pctl.PctlError(p.stderr)
    return p.stdout


class Ctx:
    p = {"domain": "example.com"}


def model(services, volumes=None):
    return {"services": services, **({"volumes": volumes} if volumes else {})}


class Variables(unittest.TestCase):
    def test_defaults_required_and_escapes(self):
        v = ci.variables("a: ${A:-x}\nb: ${B:?say}\nc: $C\nd: $$NOT\ne: ${A}\nf: ${E-}\n")
        self.assertEqual(v["A"], {"default": "x", "required": False})
        self.assertTrue(v["B"]["required"])
        self.assertIn("C", v)
        self.assertNotIn("NOT", v)
        self.assertEqual(v["E"]["default"], "")


@unittest.skipUnless(compose_cli(), "needs the docker compose CLI")
class ParseAndPlan(unittest.TestCase):
    def setUp(self):
        self._sb, pctl.sandboxed = pctl.sandboxed, direct

    def tearDown(self):
        pctl.sandboxed = self._sb

    def test_ghost_with_mysql(self):
        data, vars_ = ci.parse(pctl, GHOST)
        pl = ci.plan(pctl, Ctx(), data, vars_, {"name": "blog", "values": {"GHOST_URL": "https://blog.example.com"}})
        self.assertEqual((pl["route"], pl["port"], pl["stateful"], pl["private"]), ("ghost", 2368, True, True))
        self.assertEqual([s["service"] for s in pl["services"]], ["ghost", "mydb"])
        compose, paas = pl["files"]["apps/blog/compose.yaml"], pl["files"]["apps/blog/paas.toml"]
        self.assertIn('database__connection__host: "mydb"', compose)          # the renamed service, inside values
        self.assertIn('url: "https://blog.example.com"', compose)            # a plain variable is filled in
        self.assertIn('MONEY: "$$5"', compose)                               # a literal $ stays escaped
        self.assertNotIn("DB_PASSWORD", compose)                              # secrets never in compose.yaml
        self.assertNotIn('"example"', compose)
        self.assertIn('secrets_env = { MYSQL_ROOT_PASSWORD = "DB_PASSWORD", database__connection__password = "DB_PASSWORD" }', paas)
        self.assertIn('secrets_for = ["ghost", "mydb"]', paas)
        self.assertIn('strategy = "recreate"', paas)
        self.assertIn("private = true", paas)
        self.assertIn('volumes = ["db", "ghost_content"]', paas)
        self.assertIn('interval: "5s"', compose)                              # 2s is below the policy floor
        self.assertFalse(pl["blocked"])
        vals = ci.secret_file_values(pl, {})
        self.assertEqual(list(vals), ["DB_PASSWORD"])
        self.assertGreaterEqual(len(vals["DB_PASSWORD"]), 30)                # generated, never the file's "example"
        texts = " ".join(f["text"] for f in pl["findings"])
        self.assertIn("becomes the named volume 'ghost_content'", texts)
        self.assertIn("is called 'mydb'", texts)
        # the generated files pass the platform's own policy check
        import tomllib
        cfile = Path(tempfile.mkdtemp()) / "compose.yaml"
        cfile.write_text(compose)
        parsed = json.loads(direct(["docker", "compose", "-p", "x", "-f", "compose.yaml", "config", "--format", "json",
                                    "--no-interpolate"], cfile.parent))
        doc = tomllib.loads(paas)
        conf = Path(tempfile.mkdtemp()) / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{conf.parent}/s"\nrun_dir = "{conf.parent}/r"\ndomain = "example.com"\n'
                        '[policy]\nallowed_registries = ["127.0.0.1:5000/"]\nmax_memory = "1g"\n')
        c = pctl.Ctx(conf)
        envc = {**pctl.env_config(c, doc, "production"), "_env": "production"}
        parsed.pop("name", None)
        for vol in (parsed.get("volumes") or {}).values():
            vol.pop("name", None)
        parsed.pop("networks", None)
        for svc in parsed["services"].values():
            svc.pop("networks", None)
            for k in ("command", "entrypoint"):
                if svc.get(k) is None:
                    svc.pop(k, None)
        self.assertEqual(pctl.check_policy(c, "blog", doc, envc, parsed), [])

    def test_refusals(self):
        text = """
services:
  web:
    image: nginx:1.27
    privileged: true
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - ./nginx.conf:/etc/nginx/nginx.conf:ro
      - /etc/localtime:/etc/localtime:ro
  builder:
    build: .
"""
        data, vars_ = ci.parse(pctl, text)
        pl = ci.plan(pctl, Ctx(), data, vars_, {"name": "site"})
        blocks = [f["text"] for f in pl["findings"] if f["level"] == "block"]
        self.assertTrue(pl["blocked"])
        for needle in ("privileged", "Docker socket", "nginx.conf", "builds from source"):
            self.assertTrue(any(needle in b for b in blocks), (needle, blocks))
        self.assertFalse(any("localtime" in b for b in blocks))             # dropped with a note, not refused

    def test_include_and_bad_yaml(self):
        with self.assertRaises(ci.ImportError_):
            ci.parse(pctl, "include:\n  - other.yaml\nservices: {}\n")
        with self.assertRaises(ci.ImportError_):
            ci.parse(pctl, "services:\n  web: [unclosed\n")


class PlanFromModel(unittest.TestCase):
    """The plan on Compose's own JSON model (no docker needed)."""

    def test_literal_secret_and_composite_url(self):
        m = model({"app": {"image": "ghcr.io/acme/app:1", "ports": [{"target": 3000, "published": "80"}],
                           "environment": {"DATABASE_URL": "postgres://app:__paasvar_PGPASS__@db:5432/app",
                                           "SESSION_SECRET": "hunter22", "LOG_LEVEL": "__paasvar_LEVEL__"}},
                   "db": {"image": "postgres:16", "environment": {"POSTGRES_PASSWORD": "__paasvar_PGPASS__"},
                          "volumes": [{"type": "volume", "source": "pg", "target": "/var/lib/postgresql/data"}]}},
                  {"pg": {}})
        vars_ = {"PGPASS": {"default": None, "required": False}, "LEVEL": {"default": "info", "required": False}}
        pl = ci.plan(pctl, Ctx(), m, vars_, {"name": "shop", "values": {"PGPASS": "s3cret-pass"}})
        self.assertEqual(pl["secrets_env"], {"DATABASE_URL": "DATABASE_URL", "POSTGRES_PASSWORD": "PGPASS",
                                             "SESSION_SECRET": "SESSION_SECRET"})
        vals = ci.secret_file_values(pl, {"PGPASS": "s3cret-pass"})
        self.assertEqual(vals["DATABASE_URL"], "postgres://app:s3cret-pass@db:5432/app")
        self.assertEqual(vals["SESSION_SECRET"], "hunter22")
        self.assertIn('LOG_LEVEL: "info"', pl["files"]["apps/shop/compose.yaml"])
        self.assertEqual((pl["route"], pl["port"]), ("app", 3000))
        self.assertTrue(any("plain text" in f["text"] for f in pl["findings"]))

    def test_copied_images_pin_digest_user_and_image_volumes(self):
        m = model({"web": {"image": "nginx:1.27", "expose": ["8080"]}})
        info = {"local": "127.0.0.1:5000/import/site/web@sha256:" + "b" * 64, "user": "101:101", "user_why": "its own user",
                "digest": "sha256:" + "b" * 64, "config": {"volumes": ["/var/cache/nginx"], "ports": ["80/tcp"],
                                                           "healthcheck": {"Test": ["CMD-SHELL", "curl -f localhost:$PORT"]}}}
        pl = ci.plan(pctl, Ctx(), m, {}, {"name": "site"}, {"web": info})
        c = pl["files"]["apps/site/compose.yaml"]
        self.assertIn(info["local"], c)
        self.assertIn('user: "101:101"', c)
        self.assertIn('target: "/var/cache/nginx"', c)                       # the image's VOLUME survives releases
        self.assertIn("localhost:$$PORT", c)                                  # an image's $ never interpolates
        self.assertEqual(pl["port"], 8080)

    def test_names_and_routing_choice(self):
        m = model({"my-db": {"image": "redis:7"}, "front-end": {"image": "caddy:2", "ports": [{"target": 80}]}})
        pl = ci.plan(pctl, Ctx(), m, {}, {"name": "x"})
        self.assertEqual(pl["route"], "frontend")
        pl = ci.plan(pctl, Ctx(), m, {}, {"name": "x", "route": "my-db", "port": 6379})
        self.assertEqual((pl["route"], pl["port"]), ("mydb", 6379))
        self.assertEqual(ci.service_name("9lives", set()), "s_9lives")
        taken = set()
        self.assertEqual([ci.service_name(n, taken) for n in ("a-b", "ab", "a_b")], ["ab", "ab_2", "a_b"])
        with self.assertRaises(ci.ImportError_):
            ci.plan(pctl, Ctx(), m, {}, {"name": "Bad Name"})

    def test_a_name_when_none_is_given(self):
        class C:
            repo = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, C.repo, True)
        m = {"services": {"my_db": {"image": "mysql"}, "Front.End": {"image": "caddy", "ports": [{"target": 80}]}}}
        self.assertEqual(ci.default_name(pctl, C, "services: {}", m), "front-end")
        self.assertEqual(ci.default_name(pctl, C, "name: Shop_2\nservices: {}", m), "shop-2")
        (C.repo / "apps" / "shop-2").mkdir(parents=True)
        self.assertEqual(ci.default_name(pctl, C, "name: shop-2\n", m), "shop-2-2")        # never an existing app
        self.assertEqual(ci.default_name(pctl, C, "", {"services": {"9x": {}}}), "x")

    def test_a_required_variable_without_value_blocks(self):
        m = model({"web": {"image": "busybox", "ports": [{"target": 80}], "environment": {"MODE": "__paasvar_MODE__"}}})
        pl = ci.plan(pctl, Ctx(), m, {"MODE": {"default": None, "required": True}}, {"name": "x"})
        self.assertTrue(pl["blocked"])
        pl = ci.plan(pctl, Ctx(), m, {"MODE": {"default": None, "required": True}}, {"name": "x", "values": {"MODE": "fast"}})
        self.assertFalse(pl["blocked"])


# ------------------------------------------------------------------------------------------ images
def layer(files: dict) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as t:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    return gzip.compress(raw.getvalue())


def sha(b: bytes) -> str:
    return "sha256:" + hashlib.sha256(b).hexdigest()


class Hub:
    """A registry that wants a token first, serves an index with two platforms, and redirects nothing."""

    def __init__(self, user="", passwd=b"root:x:0:0::/root:/bin/sh\nmysql:x:999:999::/var/lib/mysql:/bin/false\n"):
        self.layer = layer({"etc/passwd": passwd, "usr/bin/x": b"x", "bin/sh": b"x"})
        self.cfg = json.dumps({"os": "linux", "architecture": "amd64", "config": {"User": user, "ExposedPorts": {"3306/tcp": {}},
                                                                                 "Volumes": {"/var/lib/mysql": {}}}}).encode()
        self.man = json.dumps({"schemaVersion": 2, "mediaType": images.MANIFEST_TYPES[0],
                               "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": sha(self.cfg), "size": len(self.cfg)},
                               "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": sha(self.layer),
                                           "size": len(self.layer)}]}).encode()
        self.index = json.dumps({"schemaVersion": 2, "mediaType": images.INDEX_TYPES[0], "manifests": [
            {"digest": "sha256:" + "c" * 64, "platform": {"os": "linux", "architecture": "arm64"}},
            {"digest": sha(self.man), "platform": {"os": "linux", "architecture": "amd64"}}]}).encode()
        self.calls = []

    def __call__(self, req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else req
        self.calls.append(url)
        if url.startswith("https://auth.docker.io/token"):
            return Resp(b'{"token": "t0k"}')
        if req.get_header("Authorization") != "Bearer t0k":
            h = Message()
            h["WWW-Authenticate"] = 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/mysql:pull"'
            raise urllib.error.HTTPError(url, 401, "unauthorized", h, io.BytesIO())
        path = url.split("/v2/library/mysql/")[1]
        if path == "manifests/8.0":
            return Resp(self.index, images.INDEX_TYPES[0])
        if path == f"manifests/{sha(self.man)}":
            return Resp(self.man, images.MANIFEST_TYPES[0])
        for b in (self.cfg, self.layer):
            if path == f"blobs/{sha(b)}":
                return Resp(b)
        raise urllib.error.HTTPError(url, 404, "nope", Message(), io.BytesIO())


class Resp(io.BytesIO):
    def __init__(self, body, ctype="application/octet-stream"):
        super().__init__(body)
        self.headers = {"Content-Type": ctype}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class Registry:
    def __init__(self):
        self.blobs, self.manifests = {}, {}

    def has(self, repo, digest):
        return digest in self.blobs

    def push_blob(self, repo, digest, path):
        self.blobs[digest] = Path(path).read_bytes()

    def get_blob(self, repo, digest):
        return self.blobs[digest]

    def put_manifest(self, repo, tag, body, media):
        self.manifests[(repo, tag)] = body
        return sha(body)


class Images(unittest.TestCase):
    def test_references(self):
        r = images.parse_ref("postgres:16")
        self.assertEqual((r["host"], r["repo"], r["tag"], r["display"]), ("docker.io", "library/postgres", "16", "postgres:16"))
        r = images.parse_ref("ghcr.io/acme/app")
        self.assertEqual((r["host"], r["repo"], r["tag"]), ("ghcr.io", "acme/app", "latest"))
        r = images.parse_ref("registry.example.com:5443/x/y:1")
        self.assertEqual((r["host"], r["repo"]), ("registry.example.com:5443", "x/y"))
        r = images.parse_ref("bitnami/redis@sha256:" + "a" * 64)
        self.assertEqual((r["repo"], r["tag"]), ("bitnami/redis", ""))
        for bad in ("", "UPPER/case", "a b", "x@sha256:12", "registry.example.com/../x", "localhost:5000/x", "10.0.0.1:5000/x"):
            with self.assertRaises(images.ImageError, msg=bad):
                images.parse_ref(bad)

    def test_private_registries_are_refused(self):
        with self.assertRaises(images.ImageError):
            images.Upstream("localhost:5000", "x", opener=lambda *a, **k: None, public=lambda h: False)

    def test_resolve_picks_amd64_behind_a_token_and_copy_reads_the_users(self):
        hub = Hub()
        info = images.resolve("mysql:8.0", opener=hub, public=lambda h: True)
        self.assertEqual(info["digest"], sha(hub.man))
        self.assertEqual(info["config"]["volumes"], ["/var/lib/mysql"])
        self.assertTrue(any(c.startswith("https://auth.docker.io/token?") for c in hub.calls))
        reg = Registry()
        with tempfile.TemporaryDirectory() as t:
            got = images.copy(info, "import/db/mysql", registry=reg, opener=hub, public=lambda h: True, tmpdir=t)
        self.assertEqual(got["image"], f"127.0.0.1:5000/import/db/mysql@{sha(hub.man)}")
        self.assertEqual(got["passwd"]["mysql"], (999, 999))
        self.assertIn(sha(hub.layer), reg.blobs)
        user, why = images.run_as(info, got["passwd"], {0, 70}, 10001)       # starts as root: its own account instead
        self.assertEqual(user, "999:999")
        self.assertIn("mysql", why)

    def test_a_manifest_that_does_not_match_its_pin_is_refused(self):
        hub = Hub()
        with self.assertRaises(images.ImageError):
            images.resolve("mysql@sha256:" + "d" * 64, opener=hub, public=lambda h: True)

    def test_layers_tell_whether_a_probe_can_run(self):
        with tempfile.TemporaryDirectory() as t:
            def scan(*layers):
                tools, pw = {}, {}
                for i, files in enumerate(layers):
                    p = Path(t) / f"l{i}"
                    p.write_bytes(layer(files))
                    got = images.scan_layer(p, pw, tools)
                    pw = got if got is not None else pw
                return images.probe_tools(tools), pw
            alpine = {"bin/busybox": b"x", "bin/sh": b"x", "etc/passwd": b"root:x:0:0::/root:/bin/sh\napp:x:1000:1000::/:/bin/sh\n"}
            probe, pw = scan(alpine)
            self.assertTrue(probe["shell"])
            self.assertEqual(pw["app"], (1000, 1000))
            probe, _ = scan({"app": b"x"})                                              # scratch: one binary
            self.assertEqual(probe, {"shell": False, "curl": None, "wget": None})
            probe, _ = scan({"usr/bin/curl": b"x", "bin/sh": b"x"}, {"bin/.wh.sh": b""})   # the shell deleted later
            self.assertEqual(probe, {"shell": False, "curl": "/usr/bin/curl", "wget": None})
            probe, _ = scan({"usr/bin/curl": b"x"}, {"usr/bin/.wh..wh..opq": b""})       # an opaque directory hides it
            self.assertEqual(probe["curl"], None)
        self.assertIsNone(images.probe_tools(None))                                        # a layer not read: unknown

    def test_health_check_for_images_without_a_shell(self):
        m = model({"web": {"image": "ghcr.io/acme/api:1", "ports": [{"target": 8080}]}})
        base = {"local": "127.0.0.1:5000/import/api/web@sha256:" + "c" * 64, "user": "10001:10001", "digest": "sha256:" + "c" * 64,
                "config": {}}
        pl = ci.plan(pctl, Ctx(), m, {}, {"name": "api"}, {"web": {**base, "probe": {"shell": False, "curl": "/usr/bin/curl", "wget": None}}})
        self.assertIn('- "CMD"\n', pl["files"]["apps/api/compose.yaml"])
        self.assertIn("/usr/bin/curl", pl["files"]["apps/api/compose.yaml"])
        self.assertFalse(pl["blocked"])
        pl = ci.plan(pctl, Ctx(), m, {}, {"name": "api"}, {"web": {**base, "probe": {"shell": False, "curl": None, "wget": "/bin/busybox wget"}}})
        self.assertIn("/bin/busybox", pl["files"]["apps/api/compose.yaml"])
        pl = ci.plan(pctl, Ctx(), m, {}, {"name": "api"}, {"web": {**base, "probe": {"shell": False, "curl": None, "wget": None}}})
        self.assertTrue(pl["blocked"])
        self.assertTrue(any("no shell" in f["text"] for f in pl["findings"]))
        pl = ci.plan(pctl, Ctx(), m, {}, {"name": "api"}, {"web": {**base, "probe": None}})   # unknown: the generic probe
        self.assertIn("CMD-SHELL", pl["files"]["apps/api/compose.yaml"])
        self.assertFalse(pl["blocked"])

    def test_run_as(self):
        info = lambda u, repo="library/x": {"config": {"user": u}, "repo": repo}
        self.assertEqual(images.run_as(info("1000"), {}, {0}, 10001)[0], "1000:1000")
        self.assertEqual(images.run_as(info("node"), {"node": (1000, 1000)}, {0}, 10001)[0], "1000:1000")
        self.assertEqual(images.run_as(info("ghost"), {}, {0}, 10001)[0], "10001:10001")          # unknown name
        self.assertEqual(images.run_as(info("70:70"), {}, {0, 70}, 10001)[0], "10001:10001")      # reserved here
        self.assertEqual(images.run_as(info("", "library/redis"), {"redis": (999, 1000)}, {0}, 10001)[0], "999:1000")
        self.assertEqual(images.run_as(info("root"), {}, {0}, 10001)[0], "10001:10001")


# ------------------------------------------------------------------------------------------ secrets_env in the core
class SecretsEnv(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        conf = Path(self.tmp) / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.tmp}/state"\nrun_dir = "{self.tmp}/run"\ndomain = "poc.test"\n'
                        '[policy]\nallowed_registries = ["127.0.0.1:5000/"]\nmax_memory = "512m"\n')
        os.environ["PAAS_DOCKER_DAEMON_JSON"] = str(Path(self.tmp) / "nodaemon.json")
        self.ctx = pctl.Ctx(conf)
        self._dec = pctl.decrypt_secrets
        pctl.decrypt_secrets = lambda ctx, ct, scope: {"DB_PASSWORD": "pw-123456", "OTHER": "x"}

    def tearDown(self):
        pctl.decrypt_secrets = self._dec
        shutil.rmtree(self.tmp, ignore_errors=True)

    def spec(self, secrets_env):
        paas = {"name": "blog", "route_service": "ghost", "port": 2368, "health_path": "/",
                "defaults": {"secrets_for": ["ghost", "db"], **({"secrets_env": secrets_env} if secrets_env else {})},
                "env": {"production": {"hosts": ["blog.poc.test"], "secrets": "secrets.production.env.age"}}}
        svc = lambda u: {"image": "127.0.0.1:5000/x@sha256:" + "a" * 64, "user": u, "healthcheck": {"test": ["CMD", "true"]}}
        return {"app": "blog", "env": "production", "release": "0" * 16, "project": "blog-production-00000000",
                "compose": {"services": {"ghost": svc("1000:1000"), "db": svc("999:999"), "cache": svc("1000:1000")}},
                "env_config": {**pctl.env_config(self.ctx, paas, "production"), "_env": "production"},
                "meta": {"route_service": "ghost", "port": 2368, "health_path": "/"}, "_secrets_ct": b"x", "violations": []}, paas

    @unittest.skipUnless(os.geteuid() == 0, "secrets are written by root into a root-owned directory, as on a server")
    def test_values_reach_only_the_services_that_get_secrets_under_their_names(self):
        s, paas = self.spec({"database__connection__password": "DB_PASSWORD", "MYSQL_ROOT_PASSWORD": "DB_PASSWORD"})
        pctl.materialize_secrets(self.ctx, s)
        envfile = pctl.binding_env_file(self.ctx, s["project"])
        self.assertEqual(envfile.read_text(), "MYSQL_ROOT_PASSWORD='pw-123456'\ndatabase__connection__password='pw-123456'\n")
        self.assertEqual(oct(envfile.stat().st_mode & 0o777), "0o400")
        o = pctl.render_override(self.ctx, s)["services"]
        self.assertEqual(o["ghost"]["env_file"], [str(envfile)])
        self.assertEqual(o["db"]["env_file"], [str(envfile)])
        self.assertNotIn("env_file", o["cache"])                              # not a receiver: never reads it
        self.assertNotIn("pw-123456", json.dumps(o))                          # values stay out of the override
        # two uids may receive secrets when they come as environment variables
        self.assertEqual([v for v in pctl.check_policy(self.ctx, "blog", paas, s["env_config"], s["compose"]) if "uid" in v], [])

    def test_without_secrets_env_files_still_need_one_uid(self):
        s, paas = self.spec(None)
        self.assertTrue(any("share one uid" in v for v in pctl.check_policy(self.ctx, "blog", paas, s["env_config"], s["compose"])))

    def test_bad_maps_and_missing_secrets(self):
        self.assertTrue(pctl.secrets_env_violations({"bad name": "X"}))
        self.assertTrue(pctl.secrets_env_violations({"OK": "lower"}))
        self.assertTrue(pctl.secrets_env_violations([]))
        self.assertEqual(pctl.secrets_env_violations({"database__x": "DB_PASSWORD"}), [])
        s, _ = self.spec({"X": "MISSING"})
        with self.assertRaises(pctl.PctlError):
            pctl.materialize_secrets(self.ctx, s)
        s, _ = self.spec({"X": "DB_PASSWORD"})
        s["_secrets_ct"] = None
        with self.assertRaises(pctl.PctlError):
            pctl.materialize_secrets(self.ctx, s)


class ConsoleSchema(unittest.TestCase):
    def test_a_compose_file_may_be_long(self):
        import console
        self.assertIsNone(console.check_body("/api/import/propose", {"text": "x" * 60000, "options": {}}))
        self.assertIsNotNone(console.check_body("/api/import/propose", {"text": "x" * 70000}))
        self.assertIsNotNone(console.check_body("/api/app/settings/propose", {"app": "x" * 5000}))

    def test_the_front_and_the_broker_take_a_body_as_long_as_its_fields_may_be(self):
        """R11-1: the schema took a 64 KB Compose file, but the front and the broker refused any body over 4 KB
        (BODY_DEFAULT) on the import routes, so a Compose file of more than about 4 KB pasted in Bridge got 413
        "body too large" (fails on 0.22.0)."""
        import console
        for (path, field), limit in console.LONG_FIELDS.items():
            worst = json.dumps({field: "\n" * (limit // 2) + "x" * (limit - limit // 2), "options": {}})
            self.assertLessEqual(len(worst.encode()), console.BODY_MAX.get(path, console.BODY_DEFAULT), path)

    def test_a_long_compose_file_reaches_the_import_review(self):
        import console
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        conf = Path(t.name) / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t.name}/state"\nrun_dir = "{t.name}/run"\nrepo_dir = "{t.name}/repo"\n'
                        'memory_budget = "1g"\ndomain = "poc.test"\n')
        (Path(t.name) / "state").mkdir()
        real = pctl.Ctx
        pctl.Ctx = lambda path=None: real(conf)
        self.addCleanup(setattr, pctl, "Ctx", real)
        seen = []
        with mock.patch.dict(os.environ, {"PAAS_CONFIG": str(conf), "PAAS_DOCKER_DAEMON_JSON": f"{t.name}/none.json"}), \
                mock.patch.object(console.Api, "import_propose", lambda api, body, who: seen.append(body) or {"ok": 1}):
            b = console.Broker(pctl, None, set())
            tok = console.mint_token(b.run_dir, "admin", 600)
            text = "services:\n  web:\n    image: nginx:1.27\n" + "".join(f"    # line {i} of a long file\n" for i in range(400))
            self.assertGreater(len(text.encode()), 8192)
            code, out = b.handle({"method": "POST", "path": "/api/import/propose", "query": {}, "body":
                                  json.dumps({"text": text, "options": {}}), "via": "loopback",
                                  "headers": {"Host": "127.0.0.1:7070", "Authorization": f"Bearer {tok}",
                                              "Content-Type": "application/json"}})
        self.assertEqual(code, 200, out)
        self.assertEqual(seen[0]["text"], text)


if __name__ == "__main__":
    unittest.main()


def git(*a, cwd=None):
    return subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True,
                          env={**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}).stdout


@unittest.skipUnless(compose_cli() and shutil.which("ssh-keygen") and shutil.which("age-keygen"), "needs docker compose, ssh-keygen, age")
class ImportEndToEnd(unittest.TestCase):
    """Bridge > Import on a standalone layout: the job is saved, the unit copies the images, pins them, commits signed
    with the secrets sealed to the state repository's recipients, and starts reconcile."""

    def setUp(self):
        os.environ["GIT_CONFIG_GLOBAL"], os.environ["GIT_CONFIG_NOSYSTEM"] = "/dev/null", "1"
        self.t = t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, t, True)
        origin = t / "state.git"
        git("init", "-q", "--bare", "-b", "main", str(origin))
        seed = t / "seed"
        git("clone", "-q", str(origin), str(seed))
        ident = t / "host.agekey"
        subprocess.run(["age-keygen", "-o", str(ident)], capture_output=True, check=True)
        self.recipient = subprocess.run(["age-keygen", "-y", str(ident)], capture_output=True, text=True, check=True).stdout.strip()
        (seed / "keys").mkdir()
        (seed / "keys" / "recipients.txt").write_text(self.recipient + "\n")
        git("add", ".", cwd=seed)
        git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "seed", cwd=seed)
        git("push", "-q", "origin", "HEAD:main", cwd=seed)
        key = t / "signer"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "host", "-f", str(key)], check=True)
        conf = t / "p.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\ndomain = "example.net"\n'
                        f'repo_url = "{origin}"\nrepo_dir = "{t}/repo"\nrepo_branch = "main"\nmemory_budget = "4g"\n'
                        f'onboarding_local_commit = true\nage_identity = "{ident}"\n'
                        '[policy]\nallowed_registries = ["127.0.0.1:5000/"]\nmax_memory = "1g"\n')
        self.ctx = pctl.Ctx(conf)
        self.ctx.run.mkdir(parents=True, exist_ok=True)
        git("clone", "-q", str(origin), str(self.ctx.repo))
        self.origin, self.ident, self.runs, self.events = origin, ident, [], []
        saved = {k: getattr(pctl, k) for k in ("gitops_status", "status", "run", "sandboxed")}
        self.addCleanup(lambda: [setattr(pctl, k, v) for k, v in saved.items()])
        signers = [{"principal": "host@test", "private_key_on_host": str(key), "signing_key": str(key)}]
        pctl.gitops_status = lambda ctx: {"repo": {"kind": "local path"}, "signers": signers, "reconcile_paused": False}
        pctl.status = lambda ctx: {"host": {"memory_budget": 4 << 30, "committed_app_memory": 0}, "apps": []}
        real_run = saved["run"]
        pctl.run = lambda args, **k: self.runs.append(args) if args[0] in ("systemd-run", "pctl", "/usr/local/sbin/pctl") else real_run(args, **k)
        pctl.sandboxed = direct
        self.ctx.event = lambda name, **kw: self.events.append((name, kw))
        hub = Hub()
        self._copy = ci.copy_images

        def copy_images(pctl_, ctx, data, name, rename=None, on_progress=None, resolve=None, copy=None):
            reg = Registry()
            return self._copy(pctl_, ctx, data, name, rename, on_progress,
                              resolve=lambda ref: images.resolve("mysql:8.0", opener=hub, public=lambda h: True),
                              copy=lambda info, target, progress=None: images.copy(info, target, registry=reg, opener=hub,
                                                                                   public=lambda h: True, progress=progress,
                                                                                   tmpdir=str(self.t)))
        ci.copy_images = copy_images
        self.addCleanup(setattr, ci, "copy_images", self._copy)

    def test_import(self):
        opts = {"name": "blog", "values": {"GHOST_URL": "https://blog.example.net"}}
        pl = ci.propose(pctl, self.ctx, GHOST, opts)
        self.assertEqual(pl["mode"], "local-commit")
        self.assertTrue(pl["validation"]["ok"], pl["validation"])
        self.assertTrue(pl["capacity"]["fits"])
        r = ci.apply(pctl, self.ctx, GHOST, opts, "admin")
        self.assertEqual(r["state"], "fetching")
        self.assertEqual(self.runs[0][:2], ["systemd-run", f"--unit={r['unit']}"])
        self.assertEqual(self.runs[0][-3:], ["import", "finish", "blog"])
        job = json.loads((self.ctx.state / "imports" / "blog.job.json").read_text())
        self.assertNotIn("DB_PASSWORD=", json.dumps(job))                      # sealed, never in the clear
        self.assertEqual(oct((self.ctx.state / "imports" / "blog.job.json").stat().st_mode & 0o777), "0o600")
        done = ci.finish(pctl, self.ctx, "blog")
        self.assertEqual(done["state"], "deploying")
        self.assertTrue(any(Path(x[0]).name == "pctl" and x[1:2] == ["reconcile"] for x in self.runs), self.runs)
        self.assertFalse((self.ctx.state / "imports" / "blog.job.json").exists())
        check = self.t / "check"
        git("clone", "-q", str(self.origin), str(check))
        allowed = self.t / "allowed"
        allowed.write_text("host@test " + " ".join((self.t / "signer.pub").read_text().split()[:2]) + "\n")
        v = subprocess.run(["git", "-c", "gpg.format=ssh", "-c", f"gpg.ssh.allowedSignersFile={allowed}", "verify-commit",
                            done["commit"]], cwd=check, capture_output=True, text=True)
        self.assertEqual(v.returncode, 0, v.stderr)
        self.assertIn("import blog: 2 services from a Docker Compose file via Bridge by admin", git("log", "-1", "--format=%s", cwd=check))
        compose = (check / "apps" / "blog" / "compose.yaml").read_text()
        self.assertIn("127.0.0.1:5000/import/blog/mydb@sha256:", compose)
        self.assertNotIn(pctl.UNBUILT, compose)
        self.assertIn('user: "999:999"', compose)                             # mysql's own account, from its /etc/passwd
        plain = subprocess.run(["age", "-d", "-i", str(self.ident), str(check / "apps" / "blog" / "secrets.production.env.age")],
                               capture_output=True, text=True, check=True).stdout
        self.assertTrue(plain.startswith("PAAS_SCOPE=blog/production\nDB_PASSWORD="))
        st = ci.status(self.ctx, "blog")
        self.assertEqual([i["state"] for i in st["images"]], ["ready", "ready"])
        with self.assertRaises(ci.ImportError_):                               # the name is taken now
            git("-C", str(self.ctx.repo), "pull", "-q")
            ci.apply(pctl, self.ctx, GHOST, opts, "admin")
