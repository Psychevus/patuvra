"""Compose import: a Docker Compose file becomes one app under the platform's policy, with its images copied and pinned."""
import gzip
import hashlib
import http.client
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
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
import appsecrets  # noqa: E402
import manifest  # noqa: E402
import composeimport as ci  # noqa: E402
import yamlsub  # noqa: E402
from composevars import MARK  # noqa: E402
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


def direct(cmd, src, extra_env=None, text=None):
    """The sandbox runs this as 'nobody' with no network on a server; here docker compose only reads a file. Values go into a `.env` there too."""
    if extra_env:
        (Path(src) / ".env").write_text("".join(f"{k}={v}\n" for k, v in extra_env.items()))
    env = {"PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": "/nonexistent"}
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
        self.assertIn('database__connection__host: "my-db"', compose)        # the renamed service keeps the name of the file as well
        self.assertIn('aliases:\n          - "my-db"\n', compose)
        self.assertIn('url: "https://blog.example.com"', compose)            # a plain variable is filled in
        self.assertIn('MONEY: "$$5"', compose)                               # a literal $ stays escaped
        self.assertNotIn("DB_PASSWORD", compose)                              # secrets never in compose.yaml
        self.assertNotIn('"example"', compose)
        self.assertIn('[env.production]\nhosts = ["blog.example.com"]\nsecrets = "secrets.production.env.age"   # DB_PASSWORD\n'
                      'secrets_env = { "mydb.MYSQL_ROOT_PASSWORD" = "DB_PASSWORD", "ghost.database__connection__password" = "DB_PASSWORD" }', paas)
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
        self.assertIn("./content is 'ghost_content' (ghost)", texts)
        self.assertIn("'my-db' is called 'mydb'", texts)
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
                           "environment": {"DATABASE_URL": f"postgres://app:{MARK.format('PGPASS')}@db:5432/app",
                                           "SESSION_SECRET": "hunter22", "LOG_LEVEL": MARK.format("LEVEL")}},
                   "db": {"image": "postgres:16", "environment": {"POSTGRES_PASSWORD": MARK.format("PGPASS")},
                          "volumes": [{"type": "volume", "source": "pg", "target": "/var/lib/postgresql/data"}]}},
                  {"pg": {}})
        vars_ = {"PGPASS": {"default": None, "required": False}, "LEVEL": {"default": "info", "required": False}}
        pl = ci.plan(pctl, Ctx(), m, vars_, {"name": "shop", "values": {"PGPASS": "s3cret-pass"}})
        self.assertEqual(pl["secrets_env"], {"app.DATABASE_URL": "DATABASE_URL", "db.POSTGRES_PASSWORD": "PGPASS",
                                             "app.SESSION_SECRET": "SESSION_SECRET"})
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

    def test_a_web_server_that_writes_in_folders_of_roots(self):
        """R14-284: the official nginx and Apache images, and every image built on one, ended at each start: "mkdir() /var/cache/nginx/client_temp failed"."""
        own = "uid=101,gid=101"

        def memory(service=None, **config):
            m = model({"web": {"image": "acme/front:1", "ports": [{"target": 80}], **(service or {})}})
            info = {"local": "127.0.0.1:5000/import/x/web@sha256:" + "b" * 64, "user": "101:101", "digest": "sha256:" + "b" * 64, "config": config}
            pl = ci.plan(pctl, Ctx(), m, {}, {"name": "x"}, {"web": info})
            web = yamlsub.loads(pl["files"]["apps/x/compose.yaml"])["services"]["web"]
            return web.get("tmpfs") or [], [v["target"] for v in web.get("volumes") or []], [f["text"] for f in pl["findings"] if "at every start" in f["text"]]
        nginx = {"env": ["NGINX_VERSION", "PATH"]}
        kept, there, said = memory(**nginx)
        self.assertEqual((kept, there), ([f"/var/cache/nginx:size=64m,{own}", f"/run:size=64m,{own}"], []))
        self.assertIn("writes in /var/cache/nginx and /run at every start, which belong to root", said[0])
        kept, _, said = memory(env=["HTTPD_PREFIX"], user="root")
        self.assertEqual(kept, [f"/usr/local/apache2/logs:size=64m,{own}"])
        self.assertIn("which belongs to root", said[0])
        for asked, want in (
                ({"user": "0:0", **nginx}, [f"/var/cache/nginx:size=64m,{own}", f"/run:size=64m,{own}"]),
                ({"user": "101", **nginx}, []),                                  # nginx-unprivileged: its folders are its own user's
                ({"user": "nginx", **nginx}, []), ({"env": ["PATH"]}, []), ({}, [])):
            self.assertEqual(memory(**asked)[0], want, asked)
        # what the file, or the image, has at that place already stays, and there is never a second mount: Compose refuses the file
        self.assertEqual(memory({"tmpfs": ["/var/run:size=8m", "/var/cache/nginx:mode=700,uid=0"]}, **nginx)[0], [f"/var/run:size=8m,{own}", f"/var/cache/nginx:mode=700,{own}"])
        kept, there, _ = memory({"volumes": [{"type": "volume", "source": "cache", "target": "/var/cache/nginx"}]}, **nginx)
        self.assertEqual((kept, there), ([f"/run:size=64m,{own}"], ["/var/cache/nginx"]))
        kept, there, _ = memory(volumes=["/var/cache/nginx"], **nginx)
        self.assertEqual((kept, there), ([f"/run:size=64m,{own}"], ["/var/cache/nginx"]))

    def test_data_in_the_home_of_root(self):
        """R14-286: `~/.flowise:/root/.flowise`, `ollama:/root/.ollama`. Nobody but root may enter /root in an image, and no service runs as root here."""
        def look(service=None, user="10001:10001", **config):
            m = model({"web": {"image": "acme/ai:1", "ports": [{"target": 80}], "volumes": [{"type": "volume", "source": "d", "target": "/root/.ollama"}], **(service or {})}})
            info = {"local": "127.0.0.1:5000/import/x/web@sha256:" + "b" * 64, "user": user, "digest": "sha256:" + "b" * 64, "config": config}
            pl = ci.plan(pctl, Ctx(), m, {}, {"name": "x"}, {"web": info})
            web = yamlsub.loads(pl["files"]["apps/x/compose.yaml"])["services"]["web"]
            return web.get("tmpfs") or [], (web.get("environment") or {}).get("HOME"), [f["text"] for f in pl["findings"] if "only root may enter" in f["text"]]
        own = "/root:size=64m,uid=10001,gid=10001"
        kept, home, said = look(env=["PATH"])
        self.assertEqual((kept, home), ([own], "/root"))
        self.assertIn("keeps data in /root/.ollama", said[0])
        self.assertEqual(look(env=["HOME"])[:2], ([own], None), "the image says where its home is")
        self.assertEqual(look({"environment": {"HOME": "/data"}}, env=[])[1], "/data")
        self.assertEqual(look(user="1000:1000", env=[])[1], "/root", "it starts as root there, whoever it runs as here")
        self.assertEqual(look({"volumes": [{"type": "volume", "source": "d", "target": "/root"}]}, env=[])[0], [], "all of it is a volume")
        self.assertEqual(look({"volumes": [{"type": "volume", "source": "d", "target": "/rootfs/x"}]}, env=[]), ([], None, []))
        self.assertEqual(look({"volumes": []}, env=[], volumes=["/root/.cache"])[:2], ([own], "/root"), "a VOLUME of the image")
        m = model({"web": {"image": "acme/ai:1", "ports": [{"target": 80}], "volumes": [{"type": "volume", "source": "d", "target": "/root/.flowise"}]}})
        node = {"local": "127.0.0.1:5000/import/x/web@sha256:" + "b" * 64, "user": "1000:1000", "digest": "sha256:" + "b" * 64, "config": {"user": "node", "env": []}}
        web = yamlsub.loads(ci.plan(pctl, Ctx(), m, {}, {"name": "x"}, {"web": node})["files"]["apps/x/compose.yaml"])["services"]["web"]
        self.assertEqual((web["tmpfs"], web.get("environment")), (["/root:size=64m,uid=1000,gid=1000"], None), "node has a home of its own")

    def test_a_file_with_databases_alone(self):
        """The one in Outline's repository is for its developers: redis was taken for the web, and the deploy failed when the proxy asked it for a page."""
        for services, names in (({"redis": {"image": "redis", "ports": [{"target": 6379}]}, "postgres": {"image": "postgres:16", "ports": [{"target": 5432}]}},
                                 "redis and postgres are"), ({"my-db": {"image": "docker.io/library/mariadb:11", "ports": [{"target": 3306}]}}, "mydb is")):
            pl = ci.plan(pctl, Ctx(), model(services), {}, {"name": "x"})
            [told] = [f for f in pl["findings"] if "nothing in it serves the web" in f["text"]]
            self.assertEqual((told["level"], pl["blocked"]), ("block", True))
            self.assertIn(f": {names} what an app keeps its data in", told["text"])
        pl = ci.plan(pctl, Ctx(), model({**services, "bot": {"image": "acme/bot:1"}}), {}, {"name": "x"})
        self.assertEqual([f["text"] for f in pl["findings"] if "nothing in it" in f["text"]], [])

    def test_what_keeps_data_and_speaks_http(self):
        """MinIO, Meilisearch or RabbitMQ with its web page alone in a file: that is what its person wants to reach, at the port that answers a browser."""
        def look(services, **opts):
            pl = ci.plan(pctl, Ctx(), model(services), {}, {"name": "x", **opts})
            told = [f for f in pl["findings"] if "keeps its data in" in f["text"]]
            self.assertTrue(all(f["level"] == "block" or f"at port {pl['port']}. Is another" in f["text"] for f in told), told)
            return pl["route"], pl["port"], [f["level"] for f in told]

        def one(image, *ports, **more):
            return {"image": image, "ports": [{"target": p} for p in ports], **more}
        for image, ports, port in (("minio/minio", (9001, 9000), 9000), ("getmeili/meilisearch:v1.12", (7700,), 7700), ("rabbitmq:3-management", (5672, 15672), 15672),
                                   ("rabbitmq:3-management-alpine", (), 15672), ("rabbitmq:3", (5672, 15672), 15672), ("clickhouse/clickhouse-server", (9000, 8123), 8123),
                                   ("docker.elastic.co/elasticsearch/elasticsearch:8.1", (9300, 9200), 9200), ("neo4j@sha256:" + "b" * 64, (7687, 7474), 7474),
                                   ("minio/minio", (9010,), 9010), ("browserless/chrome", (3000,), 3000), ("zenika/alpine-chrome", (9222,), 9222)):
            self.assertEqual(look({"it": one(image, *ports), "cache": one("redis:7", 6379)}), ("it", port, ["warn"]), (image, ports))
        self.assertEqual(look({"it": one("rabbitmq:3", 5672)})[2], ["block"])                     # without its web page it speaks AMQP alone
        self.assertEqual(look({"it": one("minio/minio", 9000, 9001)}, port=9001), ("it", 9001, ["warn"]))
        self.assertEqual(look({"it": one("rabbitmq:3-management", 5672, 15672)}, route="it"), ("it", 15672, []))
        # beside an app it is not the web, also where only it publishes a port; what makes the buckets and ends is no app
        self.assertEqual(look({"it": one("minio/minio", 9000), "app": one("acme/app", 3000)}), ("app", 3000, []))
        self.assertEqual(look({"it": one("minio/minio", 9000), "app": {"image": "acme/app", "expose": ["3000"]}}), ("app", 3000, []))
        self.assertEqual(look({"buckets": one("minio/mc"), "it": one("minio/minio", 9000)}), ("it", 9000, ["warn"]))
        self.assertEqual(look({"buckets": one("acme/tool"), "it": one("minio/minio", 9000), "x": one("acme/worker", depends_on={
            "buckets": {"condition": "service_completed_successfully"}})})[0], "x")
        self.assertEqual(look({"buckets": one("acme/tool"), "it": one("minio/minio", 9000, depends_on={
            "buckets": {"condition": "service_completed_successfully"}})}), ("it", 9000, ["warn"]))

    def test_java_takes_a_quarter_of_its_memory(self):
        """R14-291: with the 768 MB of an import, Metabase had 192 for its data."""
        def told(image=("JAVA_HOME",), **web):
            info = {"local": "127.0.0.1:5000/import/x/it@sha256:" + "b" * 64, "user": "10001:10001", "digest": "sha256:" + "b" * 64, "config": {"env": ["PATH", *image]}}
            pl = ci.plan(pctl, Ctx(), model({"it": {"image": "acme/api", "ports": [{"target": 8080}], **web}}), {}, {"name": "x"}, {"it": info})
            return [f["text"] for f in pl["findings"] if "runs on Java" in f["text"]]
        self.assertEqual(len(told()), 1)
        self.assertIn("JAVA_TOOL_OPTIONS=-XX:MaxRAMPercentage", told(["JAVA_VERSION"])[0])
        self.assertEqual(told(["NODE_VERSION"]), [])
        self.assertEqual(told(environment={"ES_JAVA_OPTS": "-Xms1g -Xmx1g"}), [])
        self.assertEqual(told(environment={"JAVA_TOOL_OPTIONS": "-XX:MaxRAMPercentage=70"}), [])
        self.assertEqual(told(command="java -Xmx400m -jar app.jar"), [])

    def test_a_health_check_of_any_length_is_read_at_once(self):
        """One pattern for the whole of it took a minute for these, and a search keeps every other thread of Bridge's broker waiting (R14-294)."""
        for said in ("curl -" + "f" * 60_000 + "!", "curl " * 12_000 + "!", "curl " + "-f! " * 15_000, "curl" + " " * 60_000 + "!", "wge" + "t" * 60_000):
            began = time.monotonic()
            self.assertFalse(ci.takes_no_error(said), said[:20])
            self.assertLess(time.monotonic() - began, 3, said[:20])

    def test_where_the_web_says_that_it_is_there(self):
        """R14-288: the platform asked everybody for "/", and what answers that with an error, as an S3 server and many an API do, never went live."""
        def look(check=None, image="acme/api", port=3000, of_image=None, **opts):
            s = {"image": image, "ports": [{"target": port}], **({"healthcheck": {"test": check}} if check else {})}
            info = {"local": "127.0.0.1:5000/import/x/it@sha256:" + "b" * 64, "user": "10001:10001", "digest": "sha256:" + "b" * 64,
                    "config": {"healthcheck": {"Test": of_image}} if of_image else {}}
            pl = ci.plan(pctl, Ctx(), model({"it": s}), {}, {"name": "x", **opts}, {"it": info} if of_image else None)
            self.assertIn(f'health_path = "{pl["health_path"]}"', pl["files"]["apps/x/paas.toml"])
            told = [f["text"] for f in pl["findings"] if "(health_path)" in f["text"]]
            self.assertEqual(len(told), 0 if pl["health_path"] == "/" or opts.get("health_path") else 1, told)
            return pl["health_path"], any("as its own health check does" in x for x in told)
        for check, path in ((["CMD", "curl", "-f", "http://localhost:3000/api/health"], "/api/health"),
                            (["CMD-SHELL", "curl -fsS http://127.0.0.1:3000/healthz || exit 1"], "/healthz"),
                            ("curl --fail http://0.0.0.0:3000/v1/up && exit 0", "/v1/up"), ("curl --fail-with-body localhost:3000/up", "/up"),
                            (["CMD", "wget", "-q", "--spider", "http://[::1]:3000/-/ready"], "/-/ready"), ("wget -qO- 'http://localhost:3000/ping' | grep ok", "/ping")):
            self.assertEqual(look(check), (path, True), check)
        # its first page, also where the check would take an error for an answer, asks another port or program, or needs more than a path
        for check in (None, ["CMD", "curl", "-f", "http://localhost:3000/"], "curl -s http://localhost:3000/health", "curl -s http://localhost:3000/health | grep -f x",
                      "curl -f http://localhost:9000/health", "curl -f http://localhost/health", "curl -f http://db:3000/health", "curl -f http://localhost:3000/health?full=1",
                      "node /app/check.js localhost:3000/health", "curl -f https://localhost:3000/health", "curl -f http://acme.localhost:3000/health"):
            self.assertEqual(look(check), ("/", False), check)
        self.assertEqual(look("curl -f http://localhost/health", port=80), ("/health", True))
        self.assertEqual(look(of_image=["CMD-SHELL", "curl -f http://localhost:3000/alive || exit 1"]), ("/alive", True))        # the image's own
        self.assertEqual(look("curl -f http://localhost:3000/health", health_path="/mine"), ("/mine", False))
        for image, port, path in (("minio/minio", 9000, "/minio/health/live"), ("minio/minio", 9010, "/minio/health/live"), ("typesense/typesense:27.1", 8108, "/health"),
                                  ("influxdb:1.8", 8086, "/ping"), ("couchdb:3", 5984, "/_up"), ("getmeili/meilisearch:v1.12", 7700, "/")):
            self.assertEqual(look(image=image, port=port), (path, False), image)
        self.assertEqual(look(["CMD", "curl", "-f", "http://localhost:9000/minio/health/ready"], "minio/minio", 9000), ("/minio/health/ready", True))
        for port, path in ((9001, "/"), (9000, "/minio/health/live")):                             # its web page has another port than S3
            pl = ci.plan(pctl, Ctx(), model({"it": {"image": "minio/minio", "ports": [{"target": 9000}, {"target": 9001}]}}), {}, {"name": "x", "port": port})
            self.assertEqual((pl["port"], pl["health_path"]), (port, path))
        with self.assertRaisesRegex(ci.ImportError_, "health path: a URL path"):
            look(health_path="health")

    def test_an_image_with_an_init_of_its_own(self):
        """R14-275: s6-overlay (linuxserver.io, serversideup) ends at once when it is not process 1, and the platform's own init was."""
        def init(service=None, **config):
            m = model({"web": {"image": "lscr.io/linuxserver/x:1", "ports": [{"target": 80}], **(service or {})}})
            info = {"local": "127.0.0.1:5000/import/x/web@sha256:" + "b" * 64, "user": "101:101", "digest": "sha256:" + "b" * 64, "config": config}
            pl = ci.plan(pctl, Ctx(), m, {}, {"name": "x"}, {"web": info})
            said = pl["files"]["apps/x/compose.yaml"]
            return True if "init: true" in said else False if "init: false" in said else None, [f["text"] for f in pl["findings"] if "init of its own" in f["text"]]
        told = "its image brings an init of its own ({}): the platform's is left out (init: false)"
        self.assertEqual(init(entrypoint=["/init"]), (False, [told.format("/init")]))
        self.assertEqual(init(entrypoint=["docker-php-serversideup-entrypoint"], cmd=["/init"]), (False, [told.format("/init")]))
        self.assertEqual(init(entrypoint=["/usr/bin/tini", "--", "/entrypoint.sh"], cmd=["node", "x.js"]), (False, [told.format("/usr/bin/tini")]))
        for own in ({"entrypoint": ["node", "server.js"]}, {"command": ["php", "-v"]}):
            self.assertEqual(init(own, entrypoint=["docker-php-serversideup-entrypoint"], cmd=["/init"]), (None, []), "what the file starts instead")
        self.assertEqual(init({"init": True}, entrypoint=["/init"]), (True, []), "the file's own word stays")
        for entrypoint, cmd in ((None, None), (["docker-entrypoint.sh"], ["mysqld"]), (["vault"], ["init"]), (["/app/init-db"], []), (["sh", "-c", "/init"], None)):
            self.assertEqual(init(entrypoint=entrypoint, cmd=cmd), (None, []), (entrypoint, cmd))

    def test_a_database_that_has_no_password_yet(self):
        """Nextcloud's own example leaves it empty, to be filled in; Firefly's keeps it in a second file. The import went on, and the app never came up."""
        def told(service, **opts):
            m = model({"web": {"image": "nginx:1", "ports": [{"target": 80}]}, "db": service})
            return [(f["level"], f["service"], f["text"].partition(": ")[2]) for f in ci.plan(pctl, Ctx(), m, {}, {"name": "x", **opts})["findings"]
                    if "does not start for the first time" in f["text"]]
        self.assertEqual(told({"image": "mariadb:lts", "environment": {"MYSQL_ROOT_PASSWORD": "", "MYSQL_PASSWORD": "", "MYSQL_USER": "nextcloud"}}),
                         [("block", "db", "MYSQL_ROOT_PASSWORD is empty in the file. Write one there, and the same wherever the app has it")])
        self.assertEqual(told({"image": "mariadb:lts", "env_file": [{"path": "/project/.db.env", "required": True}]})[0][2][:77],
                         "MYSQL_ROOT_PASSWORD is not set (/project/.db.env, where it may stand, is not ")
        self.assertEqual(told({"image": "docker.io/library/postgres:16", "command": ["postgres", "-c", "max_connections=9"]}), [("block", "db", "POSTGRES_PASSWORD is not set. Set it")])
        self.assertEqual(told({"image": "mysql:8", "command": ["--default-authentication-plugin=x"]})[0][2], "MYSQL_ROOT_PASSWORD is not set. Set it")
        for fine in ({"image": "mysql:8", "environment": {"MYSQL_ROOT_PASSWORD": "x7Kq"}}, {"image": "mysql:8", "environment": {"MYSQL_ALLOW_EMPTY_PASSWORD": "yes"}},
                     {"image": "mariadb:11", "environment": {"MARIADB_ROOT_PASSWORD": MARK.format("PW")}}, {"image": "postgres:16", "environment": {"POSTGRES_HOST_AUTH_METHOD": "trust"}},
                     {"image": "postgres:16", "command": ["psql", "-c", "select 1"]}, {"image": "postgres:16", "entrypoint": ["sh", "-c", "psql"]},
                     {"image": "redis:7"}, {"image": "ghcr.io/acme/postgres:1"}):
            self.assertEqual(told(fine), [], fine)

    def test_one_that_installs_programs_when_it_starts(self):
        """Firefly's own file has a `cron` like that."""
        for command, what in ((["sh", "-c", "apk add tzdata && crond -f"], "apk add"), (["sh", "-c", "apt-get update; apt-get install -y curl"], "apt-get install"),
                              (["sh", "-c", "apk --no-cache add curl"], "apk --no-cache add"), (["sh", "-c", "echo apk; add x"], ""), (["node", "install"], ""), (None, "")):
            m = model({"web": {"image": "nginx:1", "ports": [{"target": 80}]}, "cron": {"image": "alpine", "command": command}})
            got = [(f["level"], f["service"], f["text"]) for f in ci.plan(pctl, Ctx(), m, {}, {"name": "x"})["findings"] if "installs programs" in f["text"]]
            self.assertEqual([(a, b, c.partition(" (")[2].partition(")")[0]) for a, b, c in got], [("warn", "cron", what)] if what else [], command)

    def test_names_and_routing_choice(self):
        m = model({"my-db": {"image": "redis:7"}, "front-end": {"image": "caddy:2", "ports": [{"target": 80}]}})
        pl = ci.plan(pctl, Ctx(), m, {}, {"name": "x"})
        self.assertEqual(pl["route"], "frontend")
        pl = ci.plan(pctl, Ctx(), m, {}, {"name": "x", "route": "my-db", "port": 6379})
        self.assertEqual((pl["route"], pl["port"], [f for f in pl["findings"] if "nothing in it" in f["text"]]), ("mydb", 6379, []), "a person said so")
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

    def test_links_within_the_file(self):
        """n8n's own example for a queue has `links: [postgres, redis]`: it stopped the import, and means nothing today."""
        m = model({"web": {"image": "app", "ports": [{"target": 80}], "links": ["my-db:database", "cache", "cache:cache"],
                           "environment": {"DB": "postgres://database:5432/x", "C": "cache:6379"}},
                   "my-db": {"image": "postgres:16", "environment": {"POSTGRES_PASSWORD": "x7Kq-long"}}, "cache": {"image": "redis:7"}})
        pl = ci.plan(pctl, Ctx(), m, {}, {"name": "x"})
        self.assertFalse(pl["blocked"], pl["findings"])
        self.assertIn('DB: "postgres://database:5432/x"', pl["files"]["apps/x/compose.yaml"])
        self.assertIn('aliases:\n          - "my-db"\n          - "database"\n', pl["files"]["apps/x/compose.yaml"])
        self.assertIn('C: "cache:6379"', pl["files"]["apps/x/compose.yaml"])

    def test_links_that_cannot_be_followed(self):
        for links, more, says in ((["other"], {}, "not in this file"), (["b:db"], {"c": {"image": "z", "links": ["a:db"]}}, "another service has too"),
                                  (["b:c"], {"c": {"image": "z"}}, "another service has too")):
            m = model({"a": {"image": "x", "ports": [{"target": 80}], "links": links}, "b": {"image": "y"}, **more})
            pl = ci.plan(pctl, Ctx(), m, {}, {"name": "x"})
            with self.subTest(links):
                self.assertTrue([f for f in pl["findings"] if f["level"] == "block" and says in f["text"]], pl["findings"])
        m = model({"a": {"image": "x", "ports": [{"target": 80}], "external_links": ["other"]}})
        self.assertTrue(ci.plan(pctl, Ctx(), m, {}, {"name": "x"})["blocked"])

    def test_the_last_line_says_how_to_go_on(self):
        ok = {"blocked": False, "validation": {"ok": True}, "mode": "local-commit"}
        self.assertEqual(ci.next_step(ok), "import: add --yes")
        self.assertIn("--out DIR", ci.next_step({**ok, "mode": "manual"}))
        self.assertIn("BLOCK", ci.next_step({**ok, "blocked": True}))
        self.assertIn("validator", ci.next_step({**ok, "validation": {"ok": False}}))

    def test_what_became_of_it(self):
        self.assertEqual(ci.result("x", {"state": "live", "commit": "a" * 40}), "x: committed aaaaaaaaaaaa, live")
        self.assertEqual(ci.result("x", {"state": "not-live", "commit": "a" * 40, "error": "x/production: no"}),
                         "x: committed aaaaaaaaaaaa, NOT live: x/production: no")
        self.assertEqual(ci.result("x", {"state": "failed", "error": "why"}), "x: failed (why)")
        self.assertEqual(ci.result("x", {"state": "none"}), "x: none")

    def test_a_required_variable_without_value_blocks(self):
        m = model({"web": {"image": "busybox", "ports": [{"target": 80}], "environment": {"MODE": MARK.format("MODE")}}})
        pl = ci.plan(pctl, Ctx(), m, {"MODE": {"default": None, "required": True}}, {"name": "x"})
        self.assertTrue(pl["blocked"])
        pl = ci.plan(pctl, Ctx(), m, {"MODE": {"default": None, "required": True}}, {"name": "x", "values": {"MODE": "fast"}})
        self.assertFalse(pl["blocked"])


# ------------------------------------------------------------------------------------------ images
def layer(files: dict, dirs: dict | None = None) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as t:
        for name, (uid, gid) in (dirs or {}).items():
            ti = tarfile.TarInfo(name)
            ti.type, ti.uid, ti.gid = tarfile.DIRTYPE, uid, gid
            t.addfile(ti)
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

    def save_blob(self, repo, digest, path):
        Path(path).write_bytes(self.blobs[digest])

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
        self.assertEqual([x[:58] for x in ci._blocks(pl)], ["web: serves the web and needs a health check, and its imag"], "whose it is, also in the last line of an import")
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


    def test_who_has_the_data_is_who_an_image_that_starts_as_root_means_to_be(self):
        """mariadb: its account is called mysql. It ran as 10001 here, could not write to its own folder, and never started."""
        info = {"config": {"user": ""}, "repo": "library/mariadb"}
        passwd = {"root": (0, 0), "node": (1000, 1000), "mysql": (999, 999)}
        self.assertEqual(images.run_as(info, passwd, {0}, 10001)[0], "1000:1000")
        user, why = images.run_as(info, passwd, {0}, 10001, [(0, 0), (999, 999)])
        self.assertEqual(user, "999:999")
        self.assertIn("mysql", why)
        self.assertEqual(images.run_as(info, {}, {0}, 10001, [(33, 34)])[0], "33:34")                     # not in its list
        self.assertEqual(images.run_as(info, {}, {0}, 10001, [(0, 0)])[0], "10001:10001")
        self.assertEqual(images.run_as(info, {}, {0, 100}, 10001, [(100, 100)])[0], "10001:10001")        # reserved here
        self.assertEqual(images.run_as({**info, "config": {"user": "1000"}}, passwd, {0}, 10001, [(999, 999)])[0], "1000:1000")

    def test_a_postgres_that_runs_only_as_a_reserved_user_is_refused_with_the_way_out(self):
        for user, owners in (("", [(70, 70)]), ("70", []), ("postgres", [])):
            with self.subTest(user), self.assertRaisesRegex(images.ImageError, "Debian variant"):
                images.run_as({"config": {"user": user, "env": ["PGDATA"]}, "ref": "x/pg:1-alpine"}, {"postgres": (70, 70)},
                              {0, 70}, 10001, owners)
        self.assertEqual(images.run_as({"config": {"user": "", "env": ["PGDATA"]}}, {"postgres": (999, 999)}, {0, 70}, 10001,
                                       [(999, 999)])[0], "999:999")

    def test_the_owner_of_a_folder_comes_from_the_last_layer_that_has_it(self):
        with tempfile.TemporaryDirectory() as t:
            owners = images._folders(["/var/lib/mysql", "/srv/app/data"])
            for i, dirs in enumerate(({"var/": (0, 0), "var/lib/mysql": (0, 0), "srv/app": (5, 5)}, {"./var/lib/mysql/": (999, 998)})):
                (Path(t) / f"l{i}").write_bytes(layer({}, dirs))
                images.scan_layer(Path(t) / f"l{i}", {}, {}, owners)
            self.assertEqual(images._owner("/var/lib/mysql", owners), (999, 998))
            self.assertEqual(images._owner("/srv/app/data", owners), (5, 5))             # the image does not make it: the one above
            self.assertIsNone(images._owner("/config", images._folders(["/config"])))


class Unsteady(Hub):
    """The same registry on a line that fails: `faults` maps the end of an address to what comes before the whole answer."""

    def __init__(self, faults, **kw):
        super().__init__(**kw)
        self.faults = {k: list(v) for k, v in faults.items()}
        self.good = "t0k"

    def __call__(self, req, timeout=None):
        for end, todo in self.faults.items():
            if req.full_url.endswith(end) and todo and (req.get_header("Authorization") or "auth" in end):
                f = todo.pop(0)
                if f == "expired":
                    h = Message()
                    h["WWW-Authenticate"] = 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io"'
                    raise urllib.error.HTTPError(req.full_url, 401, "unauthorized", h, io.BytesIO())
                if isinstance(f, int):
                    raise urllib.error.HTTPError(req.full_url, f, "no", Message(), io.BytesIO())
                if isinstance(f, Exception):
                    raise f
                whole = super().__call__(req, timeout).getvalue()
                return Resp(whole[:len(whole) // 2])
        return super().__call__(req, timeout)


class ALineThatFails(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(images.time, "sleep", lambda s: self.slept.append(s))
        self.slept = []
        p.start()
        self.addCleanup(p.stop)

    def bring(self, hub, reg=None):
        info = images.resolve("mysql:8.0", opener=hub, public=lambda h: True)
        with tempfile.TemporaryDirectory() as t:
            return images.copy(info, "import/db/mysql", registry=reg or Registry(), opener=hub, public=lambda h: True, tmpdir=t)

    def test_what_breaks_off_is_asked_for_again(self):
        blob = sha(Hub().layer)[-12:]
        for fault in ("half", urllib.error.URLError(TimeoutError("timed out")), ConnectionResetError(104, "reset by peer"),
                      http.client.IncompleteRead(b"x", 9), 503):
            with self.subTest(repr(fault)):
                self.assertEqual(self.bring(Unsteady({blob: [fault, fault]}))["passwd"]["mysql"], (999, 999))
        self.assertEqual(self.bring(Unsteady({"manifests/8.0": [TimeoutError()], "auth.docker.io/token": []}))["passwd"]["mysql"], (999, 999))

    def test_a_token_that_ran_out_is_asked_for_again(self):
        """Docker Hub's lasts five minutes; a large image took longer, and was then "not a public image"."""
        hub = Unsteady({sha(Hub().layer)[-12:]: ["expired"]})
        self.bring(hub)
        self.assertEqual(sum("auth.docker.io" in c for c in hub.calls), 3)          # resolve, copy, and once more

    def test_a_clear_no_is_not_asked_twice(self):
        for code, says in ((404, "no such image or tag"), (403, "no public image of that name"), (429, "too many pulls")):
            hub = Unsteady({"manifests/8.0": [code] * 9})
            with self.subTest(code), self.assertRaisesRegex(images.ImageError, says):
                self.bring(hub)
            self.assertEqual((len(hub.faults["manifests/8.0"]), self.slept), (8, []))

    def test_a_registry_that_stays_away_is_named(self):
        for fault, says in ((urllib.error.URLError(OSError(113, "No route to host")), "docker.io does not answer this server .*No route"),
                            (TimeoutError(), "docker.io does not answer this server .TimeoutError"), (502, "HTTP 502")):
            hub = Unsteady({"manifests/8.0": [fault] * 9})
            with self.subTest(says), self.assertRaisesRegex(images.ImageError, says):
                self.bring(hub)
            self.assertEqual(9 - len(hub.faults["manifests/8.0"]), images.TRIES)

    def test_a_blob_with_other_content_is_refused_at_once(self):
        class Swapped(Hub):
            def __call__(self, req, timeout=None):
                r = super().__call__(req, timeout)
                return Resp(b"y" * len(self.layer)) if req.full_url.endswith(sha(self.layer)) else r
        with self.assertRaisesRegex(images.ImageError, "does not match its digest"):
            self.bring(Swapped())
        self.assertEqual(self.slept, [])

    def test_the_second_try_finds_the_same_user(self):
        """What was copied before is read again, however large: else the user would be another one than the first time."""
        reg, hub = Registry(), Hub()
        first = self.bring(hub, reg)
        asked = len(hub.calls)
        again = self.bring(hub, reg)
        self.assertEqual((again["passwd"], again["owners"], again["probe"]), (first["passwd"], first["owners"], first["probe"]))
        self.assertFalse([c for c in hub.calls[asked:] if sha(hub.layer) in c])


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
        envfile = appsecrets.binding_env_file(pctl, self.ctx, s["project"])
        self.assertEqual(envfile.read_text(), "MYSQL_ROOT_PASSWORD='pw-123456'\ndatabase__connection__password='pw-123456'\n")
        self.assertEqual(oct(envfile.stat().st_mode & 0o777), "0o400")
        o = pctl.render_override(self.ctx, s)["services"]
        self.assertEqual(o["ghost"]["env_file"], [str(envfile)])
        self.assertEqual(o["db"]["env_file"], [str(envfile)])
        self.assertNotIn("env_file", o["cache"])                              # not a receiver: never reads it
        self.assertNotIn("pw-123456", json.dumps(o))                          # values stay out of the override
        # two uids may receive secrets when they come as environment variables
        self.assertEqual([v for v in pctl.check_policy(self.ctx, "blog", paas, s["env_config"], s["compose"]) if "uid" in v], [])

    @unittest.skipUnless(os.geteuid() == 0, "secrets are written by root into a root-owned directory, as on a server")
    def test_a_value_with_a_quote_or_a_backslash_at_its_end_goes_in_as_it_stands(self):
        """Up to 0.26 the first was refused, and the second made a file that Compose could not read: every deploy failed."""
        for value in ("it's", "ends in \\", "\"both\" 'kinds' \\"):
            with self.subTest(value), mock.patch.object(pctl, "decrypt_secrets", lambda ctx, ct, scope, v=value: {"DB_PASSWORD": v}):
                s, _ = self.spec({"PW": "DB_PASSWORD"})
                pctl.materialize_secrets(self.ctx, s)
                named = pctl.render_override(self.ctx, s)["services"]["ghost"]["env_file"]
                self.assertEqual(named, [{"path": str(self.ctx.run / "secrets" / s["project"] / ".binding.raw"), "format": "raw"}])
                self.assertEqual(Path(named[0]["path"]).read_text(), f"PW={value}\n")
                pctl._KNOWN_SECRETS.clear()
                appsecrets.tmpfs_redactions(pctl, self.ctx, s["project"])
                self.assertEqual({v for v in pctl._KNOWN_SECRETS if v == value}, {value} if len(value) >= 6 else set())
        with self.assertRaisesRegex(pctl.PctlError, "it has a line break"):
            appsecrets.binding_env_text(pctl, {"X": "two\nlines"})

    @unittest.skipUnless(os.geteuid() == 0, "secrets are written by root into a root-owned directory, as on a server")
    def test_what_one_service_alone_gets(self):
        """Two services that mean two values by one name (PASSWORD): `ghost.PASSWORD` and `db.PASSWORD`. What has no service's name goes to both."""
        s, paas = self.spec({"ghost.PASSWORD": "DB_PASSWORD", "db.PASSWORD": "OTHER", "BOTH": "OTHER"})
        pctl.materialize_secrets(self.ctx, s)
        at = self.ctx.run / "secrets" / s["project"]
        o = pctl.render_override(self.ctx, s)["services"]
        self.assertEqual({n: [Path(f).read_text() for f in o[n].get("env_file", [])] for n in o},
                         {"ghost": ["BOTH='x'\n", "PASSWORD='pw-123456'\n"], "db": ["BOTH='x'\n", "PASSWORD='x'\n"], "cache": []})
        self.assertEqual({f.name: oct(f.stat().st_mode & 0o777) for f in at.iterdir() if f.name.startswith(".")},
                         {".binding.env": "0o400", ".binding.env.ghost": "0o400", ".binding.env.db": "0o400"})
        pctl._KNOWN_SECRETS.clear()
        appsecrets.tmpfs_redactions(pctl, self.ctx, s["project"])
        self.assertIn("pw-123456", pctl._KNOWN_SECRETS, "taken out of every log and answer, too")
        self.assertEqual([v for v in pctl.check_policy(self.ctx, "blog", paas, s["env_config"], s["compose"]) if "secret" in v], [])
        with mock.patch.object(pctl, "decrypt_secrets", lambda ctx, ct, scope: {"DB_PASSWORD": "it's one", "OTHER": "x"}):
            s, _ = self.spec({"ghost.PASSWORD": "DB_PASSWORD"})
            pctl.materialize_secrets(self.ctx, s)
            o = pctl.render_override(self.ctx, s)["services"]
            self.assertEqual((o["ghost"]["env_file"], "env_file" in o["db"]), ([{"path": str(at / ".binding.raw.ghost"), "format": "raw"}], False))
            self.assertEqual((at / ".binding.raw.ghost").read_text(), "PASSWORD=it's one\n")
            pctl._KNOWN_SECRETS.clear()
            appsecrets.tmpfs_redactions(pctl, self.ctx, s["project"])
            self.assertIn("it's one", pctl._KNOWN_SECRETS)

    def test_the_ways_to_write_it(self):
        """TOML reads `web.KEY = "A"` without quotes as a table."""
        for m in ({"web.KEY": "A", "B": "C"}, {"web": {"KEY": "A"}, "B": "C"}):
            paas = {"name": "x", "route_service": "web", "port": 1, "health_path": "/", "defaults": {"secrets_env": m}, "env": {"production": {}, "staging": {"secrets_env": {}}}}
            self.assertEqual(pctl.env_config(self.ctx, paas, "production")["secrets_env"], {"web.KEY": "A", "B": "C"})
            self.assertEqual(pctl.env_config(self.ctx, paas, "staging")["secrets_env"], {}, "none here, whatever [defaults] says")
        said = lambda m, *to: manifest.secrets_env_violations(pctl, m, to)                       # noqa: E731
        self.assertEqual((said({}), said({"web.KEY": "A"}, "web")), ([], []))
        self.assertEqual(said({"db.KEY": "A"}, "web"), ["secrets_env.db.KEY: 'db' is no service that gets the secrets (secrets_for = [\"web\"])"])
        self.assertEqual(len(said({"web.bad name": "A"}, "web")), 1)

    def test_without_secrets_env_files_still_need_one_uid(self):
        s, paas = self.spec(None)
        self.assertTrue(any("share one uid" in v for v in pctl.check_policy(self.ctx, "blog", paas, s["env_config"], s["compose"])))

    def test_bad_maps_and_missing_secrets(self):
        self.assertTrue(manifest.secrets_env_violations(pctl, {"bad name": "X"}))
        self.assertTrue(manifest.secrets_env_violations(pctl, {"OK": "lower"}))
        self.assertTrue(manifest.secrets_env_violations(pctl, []))
        self.assertEqual(manifest.secrets_env_violations(pctl, {"database__x": "DB_PASSWORD"}), [])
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
            self.assertIsNone(console.check_body(path, {field: json.loads(worst)[field]}), path)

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
        with mock.patch.dict(os.environ, {"PAAS_CONF": str(conf), "PAAS_DOCKER_DAEMON_JSON": f"{t.name}/none.json"}), \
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
                              copy=lambda info, target, progress=None, mounts=(): images.copy(
                                  info, target, registry=reg, opener=hub, public=lambda h: True, progress=progress,
                                  tmpdir=str(self.t), mounts=mounts))
        ci.copy_images = copy_images
        self.addCleanup(setattr, ci, "copy_images", self._copy)

    def test_import(self):
        opts = {"name": "blog", "values": {"GHOST_URL": "https://blog.example.net"}}
        self.assertEqual(ci.status(self.ctx, "blog"), {"app": "blog", "state": "none"})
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
        self.assertEqual(done["state"], "not-live")                            # `pctl reconcile` is not real here
        self.assertIn("blog/production: the reconcile after the import did not get as far", done["error"])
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

    def test_without_a_name_and_after_one_that_was_killed(self):
        """`pctl import compose FILE --yes`: "no import job for ", and from then on "an import of blog is already running"."""
        self.addCleanup(self.ctx.__dict__.pop, "active", None)
        name = ci.apply(pctl, self.ctx, "name: blog\n" + GHOST, {}, "admin", start=False)["app"]
        self.assertEqual(name, "blog")
        self.assertEqual(ci.status(self.ctx, "blog")["state"], "fetching")      # and there it was killed
        self.assertFalse([r for r in self.runs if r[0] == "systemd-run"])
        ci.apply(pctl, self.ctx, "name: blog\n" + GHOST, {}, "admin", start=False)
        self.ctx.active = lambda app, env: "r1"
        self.assertEqual(ci.finish(pctl, self.ctx, name)["state"], "live")
        self.assertEqual(ci.status(self.ctx, "blog")["error"], None)

    def test_one_at_a_time(self):
        ci.apply(pctl, self.ctx, GHOST, {"name": "blog"}, "admin", start=False)
        with pctl.locked(self.ctx, "import-blog", blocking=False):                       # its process is at work
            for go in (lambda: ci.apply(pctl, self.ctx, GHOST, {"name": "blog"}, "admin"), lambda: ci.finish(pctl, self.ctx, "blog")):
                with self.assertRaisesRegex(ci.ImportError_, "already running"):
                    go()
        run = pctl.run
        pctl.run = lambda args, **k: subprocess.CompletedProcess(args, 0, "activating\n", "") if args[0] == "systemctl" else run(args, **k)
        ci._status(self.ctx, "blog", unit="paas-import-blog-abcdef")                     # its unit was started a moment ago
        with self.assertRaisesRegex(ci.ImportError_, "already running"):
            ci.apply(pctl, self.ctx, GHOST, {"name": "blog"}, "admin")

    def test_why_it_is_not_live(self):
        self.ctx.active = lambda app, env: "r1" if env == "production" else None
        self.assertEqual(ci._outcome(pctl, self.ctx, "blog", ["production"]), {"state": "live", "error": None})
        import envstate
        for nxt, says in ((None, "pctl explain blog staging"), ("pctl approve 1", "pctl approve 1")):
            with mock.patch.object(envstate, "now", lambda p, ctx, app, env: {"said": f"{env} failed at health: no room", "next": nxt}):  # noqa: B023
                self.assertEqual(ci._outcome(pctl, self.ctx, "blog", ["production", "staging"]),
                                 {"state": "not-live", "error": f"blog/staging: staging failed at health: no room (now: {says})"})
        with mock.patch.object(envstate, "now", lambda p, ctx, app, env: {"said": "failed; now: pctl deploy blog staging", "next": "x"}):
            self.assertEqual(ci._outcome(pctl, self.ctx, "blog", ["staging"])["error"], "blog/staging: failed; now: pctl deploy blog staging")

    def test_an_image_that_cannot_be_had_is_an_answer_not_a_crash(self):
        def gone(ref):
            raise images.ImageError("docker.io/library/nope: no such image or tag (HTTP 404)")
        with mock.patch.object(images, "resolve", gone), mock.patch.object(ci, "copy_images", self._copy):
            ci.apply(pctl, self.ctx, GHOST, {"name": "blog"}, "admin", start=False)
            with self.assertRaisesRegex(ci.ImportError_, "ghost: docker.io/library/nope: no such image"):
                ci.finish(pctl, self.ctx, "blog")
        self.assertEqual(ci.status(self.ctx, "blog")["state"], "failed")

    def test_postgres_on_alpine_is_taken_on_debian(self):
        for was, now in (("postgres:16-alpine", "postgres:16"), ("docker.io/library/postgres:15.4-alpine3.18", "docker.io/library/postgres:15.4"),
                         ("postgis/postgis:16-3.4-alpine", "postgis/postgis:16-3.4"), ("redis:7-alpine", "redis:7-alpine"), ("postgres:alpine", "postgres:latest"), ("mirror.gcr.io/library/postgres:16-alpine", "mirror.gcr.io/library/postgres:16"),
                         ("postgres:16", "postgres:16"), ("me/postgres:16-alpine", "me/postgres:16-alpine")):
            data, _ = ci.parse(pctl, f"services:\n  db:\n    image: {was}\n    ports: ['80:80']\n")
            with self.subTest(was):
                self.assertEqual(data["services"]["db"]["image"], now)
                notes = [f["text"] for f in ci.plan(pctl, Ctx(), data, {}, {"name": "x"})["findings"] if was in f["text"]]
                self.assertEqual(len(notes), was != now)
