"""The health check for an image from a repository's own Dockerfile (pctl/ownimage.py): what the last stage is, which program can
ask in it, and the same question asked for real with curl, with wget and with nothing but bash."""
import http.server
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import ownimage  # noqa: E402
import yamlsub  # noqa: E402

GO = """# syntax=docker/dockerfile:1
ARG GO_VERSION=1.25
FROM golang:${GO_VERSION}-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -o /out/app ./cmd/app
EXPOSE 9999
FROM scratch
COPY --from=build /out/app /app
EXPOSE 8080
USER 10001
ENTRYPOINT ["/app"]
"""


class LastStage(unittest.TestCase):
    def test_the_builder_does_not_count(self):
        last = ownimage.last_stage(GO)
        self.assertEqual((last["base"], last["port"], last["health"], last["wget"]), ("scratch", 8080, None, None))

    def test_a_stage_made_of_another_keeps_what_that_one_has(self):
        last = ownimage.last_stage("ARG BASE=nginx\nFROM --platform=linux/amd64 ${BASE}:1.29-alpine AS web\nEXPOSE 8080\n"
                                   'HEALTHCHECK --interval=5s CMD ["/check", "-q"]\nFROM node:24 AS assets\nRUN npm ci\nfrom web\nCOPY --from=assets /x /y\n')
        self.assertEqual((last["base"], last["port"], last["health"]), ("nginx:1.29-alpine", 8080, ["/check", "-q"]))

    def test_defaults_comments_and_lines_that_go_on(self):
        last = ownimage.last_stage("FROM ${IMAGE:-python:3.12-slim}\n# EXPOSE 1\nHEALTHCHECK \\\n  --timeout=3s \\\n  # a word\n  CMD [\"python\", \\\n \"-V\"]\n"
                                   "EXPOSE 8000/tcp 9000")
        self.assertEqual((last["base"], last["port"], last["health"]), ("python:3.12-slim", 8000, ["python", "-V"]))

    def test_a_healthcheck_as_a_shell_line_or_none_is_not_taken_as_words(self):
        for line in ("HEALTHCHECK CMD curl -f http://localhost/", "HEALTHCHECK NONE", 'HEALTHCHECK CMD ["a", 1]', 'HEALTHCHECK CMD ["a"',
                     'HEALTHCHECK CMD ["a\\nb"]'):
            self.assertIsNone(ownimage.last_stage(f"FROM scratch\n{line}\n")["health"], line)

    def test_a_wget_that_was_copied_in(self):
        for line, want in (("COPY --from=busybox:stable-musl /bin/wget /bin/wget", ["/bin/wget"]),
                           ("COPY --from=tools --chmod=755 /bin/busybox /usr/bin/", ["/usr/bin/busybox", "wget"]),
                           ("COPY --from=build /out/app /app", None)):
            self.assertEqual(ownimage.last_stage(f"FROM scratch\n{line}\n")["wget"], want, line)

    def test_nothing_or_nonsense_is_an_image_that_is_not_known(self):
        for text in ("", "\n\n", "FROM\n", "RUN x\\", "\\"):
            self.assertEqual(ownimage.last_stage(text)["base"], "", repr(text))


class ItsPort(unittest.TestCase):
    """A site behind nginx, or FastAPI as its own documentation writes the Dockerfile, names no port with EXPOSE: the launch asked
    3000 or 8080, where nobody listens."""

    def port(self, dockerfile: str, files: dict | None = None):
        return ownimage.listens(ownimage.last_stage(dockerfile), (files or {}).get)

    def test_what_is_exposed_wins(self):
        self.assertEqual(self.port('FROM nginx\nEXPOSE 8080\nCMD ["serve", "-p", "3000"]\n'), (8080, "Dockerfile: EXPOSE 8080"))

    def test_the_words_of_the_command(self):
        for line, want in (('CMD ["fastapi", "run", "app/main.py", "--port", "80"]', 80), ("CMD streamlit run a.py --server.port=8501", 8501),
                           ('CMD ["gunicorn", "-b", "0.0.0.0:8000", "app:app"]', 8000), ("CMD gunicorn --bind :8001 app:app", 8001),
                           ('ENTRYPOINT ["serve"]\nCMD ["-s", "dist", "-l", "3000"]', 3000), ("CMD python manage.py runserver 0.0.0.0:8000", 8000),
                           ('CMD ["python", "-m", "http.server", "9000"]', 9000), ('CMD ["php", "-S", "[::]:8080", "-t", "public"]', 8080)):
            got = self.port(f"FROM python:3.13-slim\n{line}\n")
            self.assertEqual(got and got[0], want, line)
            self.assertIn(str(want), got[1])

    def test_words_that_are_no_port(self):
        for line in ('CMD ["node", "server.js"]', "CMD uvicorn app:app --port ${PORT:-x}", 'CMD ["java", "-Xmx512m", "-jar", "app-1.2.jar"]',
                     "CMD [\"app\", \"--port\", \"99999\"]", "CMD echo at 12:30:45x", 'CMD ["x", "a:b"]', 'CMD ["x", "--reports", "12"]'):
            self.assertIsNone(self.port(f"FROM python:3.13-slim\n{line}\n"), line)

    def test_nginx_says_it_in_its_configuration_or_listens_where_it_always_does(self):
        text = "FROM node:24 AS b\nEXPOSE 5173\nRUN npm run build\nFROM nginx:1.29-alpine\nCOPY --from=b /app/dist /usr/share/nginx/html\n"
        self.assertEqual(self.port(text)[0], 80)
        self.assertIn("FROM nginx:1.29-alpine", self.port(text)[1])
        conf = {"deploy/site.conf": "server {\n    listen       8081 default_server;\n    listen [::]:8081;\n}\n", "v6.conf": "server { }\nlisten [::]:9090;",
                "templates/x.template": "server { listen ${PORT}; }"}
        for line, want in (("COPY deploy/site.conf /etc/nginx/conf.d/default.conf", 8081), ("COPY --chown=1:1 ./deploy/site.conf /etc/nginx/nginx.conf", 8081),
                           ('COPY ["v6.conf", "/etc/nginx/conf.d/default.conf"]', 9090), ("ADD /deploy/site.conf /etc/nginx/conf.d/", 8081),
                           ("COPY templates/x.template /etc/nginx/templates/default.conf.template", 80), ("COPY gone.conf /etc/nginx/conf.d/", 80)):
            self.assertEqual(self.port(text + line + "\n", conf)[0], want, line)

    def test_a_file_outside_the_repository_is_not_read(self):
        asked = []
        ownimage.listens(ownimage.last_stage("FROM nginx\nCOPY ../../etc/shadow /etc/nginx/x\n"), asked.append)
        self.assertEqual(asked, [])

    def test_what_base_images_are_known_for(self):
        for base, want in (("httpd:2.4", 80), ("caddy", 80), ("php:8.4-apache", 80), ("docker.io/library/nginx@sha256:" + "b" * 64, 80),
                           ("nginxinc/nginx-unprivileged:alpine", 8080), ("tomcat:11", 8080), ("php:8.4-fpm", None), ("nginx-exporter:1", None), ("alpine", None)):
            got = self.port(f"FROM {base}\n")
            self.assertEqual(got and got[0], want, base)


class WhoAsks(unittest.TestCase):
    def ask(self, dockerfile: str) -> list[str]:
        return ownimage.health_test(ownimage.last_stage(dockerfile), 8080, "/healthz")

    def test_an_image_with_a_shell_asks_with_what_it_has(self):
        for base in ("golang:1.25-alpine", "debian:bookworm-slim", "nginx", "ruby:3.4-slim", "cgr.dev/chainguard/node:latest-dev", "ghcr.io/acme/base:1"):
            test = self.ask(f"FROM {base}\n")
            self.assertEqual(test[0], "CMD-SHELL", base)
            for part in ("command -v curl", "command -v wget", "/dev/tcp/127.0.0.1/8080", "http://127.0.0.1:8080/healthz"):
                self.assertIn(part, test[1])

    def test_nobody_is_asked_with_a_program_that_only_recipes_put_there(self):
        """Up to 0.26 this was the check of every repository with its own Dockerfile that was neither Node nor Python."""
        for text in (GO, "FROM nginx:alpine\n", "FROM php:8.4-apache\n", "FROM eclipse-temurin:21-jre\n", ""):
            self.assertNotIn("/bin/healthcheck", " ".join(self.ask(text)))

    def test_an_image_without_a_shell(self):
        given = "\nCOPY --from=busybox:stable-musl /bin/wget /bin/wget\n"
        for text, first in ((GO + given, "/bin/wget"), ("FROM gcr.io/distroless/static-debian12:debug-nonroot\n", "/busybox/wget"),
                            ("FROM gcr.io/distroless/nodejs24-debian13@sha256:" + "a" * 64 + "\n", "/nodejs/bin/node"),
                            ("FROM cgr.dev/chainguard/node\n", "node"), ("FROM gcr.io/distroless/python3-debian12\n", "python3"),
                            ('FROM scratch\nHEALTHCHECK CMD ["/app", "health"]\n', "/app"), (GO, "/bin/wget")):
            test = self.ask(text)
            self.assertEqual(test[:2], ["CMD", first], text)
            self.assertTrue(first == "/app" or any("http://127.0.0.1:8080/healthz" in w for w in test), text)

    def test_the_owner_is_told_what_has_to_be_added(self):
        self.assertIn(ownimage.WGET, ownimage.lacks(ownimage.last_stage(GO)))
        self.assertIn("built on scratch", ownimage.lacks(ownimage.last_stage(GO)))
        for text in (GO + ownimage.WGET + "\n", "FROM alpine\n", "", 'FROM scratch\nHEALTHCHECK CMD ["/app", "health"]\n',
                     "FROM gcr.io/distroless/nodejs24-debian13\n", "FROM gcr.io/distroless/static:debug\n"):
            self.assertEqual(ownimage.lacks(ownimage.last_stage(text)), "", text)

    def test_the_line_that_is_named_is_the_one_that_is_read_back(self):
        last = ownimage.last_stage(f"FROM scratch\n{ownimage.WGET}\n")
        self.assertEqual(ownimage.health_test(last, 80, "/")[1], "/bin/wget")

    def test_where_the_server_writes_at_every_start(self):
        for base, want in (("nginx:alpine", ["/var/cache/nginx", "/run"]), ("docker.io/library/nginx@sha256:" + "b" * 64, ["/var/cache/nginx", "/run"]),
                           ("httpd:2.4-alpine", ["/usr/local/apache2/logs"]), ("nginxinc/nginx-unprivileged:alpine", []), ("php:8.4-apache", ["/run"]), ("php:8.4-fpm-alpine", []), ("scratch", [])):
            self.assertEqual(ownimage.scratch_dirs(ownimage.last_stage(f"FROM {base}\n")), want, base)


class AsPeopleReadIt(unittest.TestCase):
    def test_compose_reads_back_the_same_words(self):
        for text in (GO, "FROM alpine\n", "FROM gcr.io/distroless/nodejs24-debian13\n"):
            test = ownimage.health_test(ownimage.last_stage(text), 3000, "/up")
            doc = yamlsub.loads("healthcheck:\n" + "\n".join(ownimage.as_yaml(test, "  ")) + "\n  interval: 15s\n")
            self.assertEqual(doc, {"healthcheck": {"test": test, "interval": "15s"}})

    def test_a_dollar_reaches_the_container_as_one(self):
        """Compose replaces $NAME in every value; $$ is a dollar."""
        test = ownimage.health_test({"base": "alpine"}, 80, "/")
        self.assertNotRegex(test[1], r"(?<!\$)\$(?!\$)")
        own = ownimage.health_test({"base": "scratch", "health": ["/app", "$HOME"]}, 80, "/")
        self.assertEqual(own, ["CMD", "/app", "$$HOME"])


class Site(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        code = {"/": 200, "/moved": 302, "/bad": 400, "/broken": 503}.get(self.path, 404)
        if self.path == "/https":                                    # a framework that sends every plain request to https
            code = 200 if self.headers.get("X-Forwarded-Proto") == "https" else 301
        self.send_response(code)
        if code in (301, 302):
            self.send_header("Location", "https://127.0.0.1:1/" if code == 301 else "/")
        self.end_headers()
        self.wfile.write(b"x")

    def log_message(self, *_):
        pass


@unittest.skipUnless(shutil.which("bash"), "no bash")
class AskedForReal(unittest.TestCase):
    """The words themselves, run by a shell that finds one of the three programs."""

    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def ask(self, path: str, program: str | None, port: int | None = None) -> subprocess.CompletedProcess:
        test = ownimage.health_test({"base": "debian"}, port or self.port, path)
        with tempfile.TemporaryDirectory() as d:
            for name in ("bash", *([program] if program else [])):
                os.symlink(shutil.which(name), Path(d) / name)
            env = {"PATH": d}
            return subprocess.run([shutil.which("sh"), "-c", test[1].replace("$$", "$")], env=env, capture_output=True, text=True, timeout=30)

    def test_each_of_the_three(self):
        for program in ("curl", "wget", None):
            if program and not shutil.which(program):
                continue
            with self.subTest(program=program):
                self.assertEqual(self.ask("/", program).returncode, 0)
                for path, code in (("/bad", "400"), ("/broken", "503"), ("/none", "404")):
                    got = self.ask(path, program)
                    self.assertNotEqual(got.returncode, 0, path)
                    self.assertIn(code, got.stderr + got.stdout, f"{program} does not say what the app answered")
                nobody = self.ask("/", program, port=1)
                self.assertNotEqual(nobody.returncode, 0)
                self.assertIn("refused", (nobody.stderr + nobody.stdout).lower().replace("couldn't connect", "refused").replace("failed to connect", "refused"))

    def test_a_site_that_sends_everybody_to_https_is_alive(self):
        for program in ("curl", "wget", None):
            if program and not shutil.which(program):
                continue
            with self.subTest(program=program):
                self.assertEqual(self.ask("/https", program).returncode, 0)

    def test_what_is_said_has_a_known_cause(self):
        """The last answer of the check is kept with a failed release (rollout.asked_last) and read by diagnose.py."""
        import diagnose
        for program in ("curl", "wget", None):
            if program and not shutil.which(program):
                continue
            got = self.ask("/bad", program)
            said = [ln for ln in (got.stderr + got.stdout).splitlines() if ln.strip()][-1]
            rec = {"result": "failed", "release": "a" * 64, "stage": "health", "error": "container shop-web-1 is unhealthy", "logs": "",
                   "health": f"web: exit {got.returncode}, {said}"}
            with self.subTest(program=program, said=said):
                self.assertEqual(diagnose.of_record(rec, "shop", "production")["class"], "health_answer")


if __name__ == "__main__":
    unittest.main()
