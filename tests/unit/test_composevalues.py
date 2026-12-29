"""The variables, secrets, names and folders of a Docker Compose file that is imported (pctl/composevars.py, composesecrets.py, composeimport.py), on
what the files of well-known projects do. The end to end run: tests/realistic/compose_import_e2e.py.
Run: python3 -m unittest discover -s tests/unit -v"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import composeimport as ci  # noqa: E402
import composesecrets as cs  # noqa: E402
import composevars as cv  # noqa: E402
from composevars import MARK  # noqa: E402
from test_composeimport import Ctx, compose_cli, direct, pctl  # noqa: E402


def m(name: str) -> str:
    return MARK.format(name)


class Variables(unittest.TestCase):
    def test_which_ones_with_which_defaults(self):
        v = cv.variables("a: ${A:-x}\nb: ${B:?say it}\nc: $C\nd: $$NOT\ne: ${A:-y}\nf: ${E-}\ng: ${F:=f} ${G=g} ${H?}\nh: ${O:+-p ${P}}\n")
        self.assertEqual({k: x["default"] for k, x in v.items()}, {"A": "x", "B": None, "C": None, "E": "", "F": "f", "G": "g", "H": None, "O": None, "P": None})
        self.assertEqual({k for k, x in v.items() if x["required"]}, {"B", "H"})
        self.assertEqual((v["B"]["says"], v["A"]["others"], v["O"]["only_if"]), ("say it", ["y"], True))
        self.assertEqual(cv.variables("${A:-} ${A:-x}")["A"]["default"], "x", "the first that says something")

    def test_one_in_the_default_of_another(self):
        v = cv.variables("u: ${URL:-postgres://${USER:-app}:${PW}@${HOST:-db}/x$$y}")
        self.assertEqual(v["URL"]["default"], f"postgres://{m('USER')}:{m('PW')}@{m('HOST')}/x$y")
        self.assertEqual({k: x["default"] for k, x in v.items() if k != "URL"}, {"USER": "app", "PW": None, "HOST": "db"})
        self.assertEqual(cv.settled("URL", v, {}), "postgres://app:@db/x$y")
        self.assertEqual(cv.settled("URL", v, {"PW": "p", "USER": ""}), "postgres://app:p@db/x$y")
        self.assertEqual(cv.settled("URL", v, {"URL": "given"}), "given")
        self.assertIsNone(cv.settled("PW", v, {}))
        self.assertEqual(cv.shown(v["URL"]["default"]), "postgres://${USER}:${PW}@${HOST}/x$y")
        self.assertIsNone(cv.shown(None))

    def test_a_brace_that_never_ends_and_a_very_deep_one(self):
        self.assertEqual(set(cv.variables("a: ${A:-x\nb: ${B}\n")), {"B"})
        self.assertEqual(cv.variables("a: ${A:-x\nb: 1}\n"), {})                          # a brace in the next line is not its end
        self.assertEqual(cv.variables("${" * 60000), {})                                 # in one pass: no minutes for a file of open braces
        deep = "x"
        for n in range(9):
            deep = f"${{V{n}:-{deep}}}"
        with self.assertRaisesRegex(cv.Unreadable, "deep"):
            cv.variables(deep.replace("x", "${V9:-x}"))
        loop = cv.variables("${A:-${B:-${A}}}")
        self.assertEqual(cv.settled("A", loop, {}), "")
        self.assertEqual(ci._behind("A", loop), {"A", "B"})

    def test_every_use_has_a_number_of_its_own(self):
        body, uses = cv.numbered("i: ${A}${B:-x}\nj: $A $$A ${C:+--c ${A}} ${D?no}\n")
        self.assertEqual(body, "i: ${PAASVAR_0}${PAASVAR_1}\nj: ${PAASVAR_2} $$A ${PAASVAR_3:+--c ${PAASVAR_4}} ${PAASVAR_5}\n")
        self.assertEqual(uses, [("A", ""), ("B", ":-"), ("A", ""), ("C", ":+"), ("A", ""), ("D", "?")])

    def test_what_compose_puts_there(self):
        has = {"A": "a", "E": ""}.get
        for text, want in (("${A:-x}", "a"), ("${E:-x}", "x"), ("${E-x}", ""), ("${N-x}", "x"), ("${N:=x}", "x"), ("${A:+y}", "y"), ("${E:+y}", ""), ("${N+y}", ""),
                           ("${N:-${A}b}", "ab"), ("$A$$A", "a$A"), ("${N}", ""), ("${N:-$$5}", "$5")):
            self.assertEqual(cv.expand(text, has), want, text)


class DotEnv(unittest.TestCase):
    def test_lines(self):
        text = """\ufeff# what the app is told
A=1
export B = two words   # and why
C='single $A # kept'
D="double $A \\"q\\" \\n\\t\\\\ $$" # gone
E=
F=#nothing
G=a#b
H: colon
I=${A}${B:-x}-${NOT:-fallback}
BARE
K="-----BEGIN
two
-----END"
L=back\\$slash
dotted.name=1\r
"""
        self.assertEqual(cv.dotenv(text), {"A": "1", "B": "two words", "C": "single $A # kept", "D": 'double 1 "q" \n\t\\ $', "E": "", "F": "", "G": "a#b", "H": "colon",
                                           "I": "1two words-fallback", "K": "-----BEGIN\ntwo\n-----END", "L": "back$slash", "dotted.name": "1"})

    def test_what_it_refuses(self):
        for text, says in (("A=1\nnot a line\n", "line 2 "), ('A="never\nends', "line 1 .*the quote of A never ends"), ("A=" + "x" * 70000, "larger than 64 KB"),
                           ("A0=" + "x" * 1000 + "".join(f"\nA{n}=$A{n - 1}$A{n - 1}" for n in range(1, 12)), "longer than 64 KB")):
            with self.subTest(says), self.assertRaisesRegex(cv.Unreadable, says):
                cv.dotenv(text)

    def test_two_files_and_what_the_owner_types(self):
        got = ci.with_values({"env": {".env": "A=1\nB=2", "web.env": "B=2\nC=3"}, "values": {"A": "typed"}, "name": "x"})
        self.assertEqual(got, {"name": "x", "values": {"A": "typed", "B": "2", "C": "3"}, "env_names": {".env": ["A", "B"], "web.env": ["B", "C"]}})
        self.assertEqual(ci.with_values({"env": "A=1"})["env_names"], {".env": ["A"]})
        self.assertEqual(ci.with_values({"values": {"A": "1"}}), {"values": {"A": "1"}})
        with self.assertRaisesRegex(ci.ImportError_, "B has another value in web.env"):
            ci.with_values({"env": {".env": "B=2", "web.env": "B=3"}})
        with self.assertRaisesRegex(ci.ImportError_, "line 1"):
            ci.with_values({"env": "what is this"})


class Told(unittest.TestCase):
    """What Compose is given for a marker it could not take. The lines are those of Compose v5.8.1."""
    PORT = 'invalid hostPort: __paasvar0__'
    TARGET = "failed to cast to expected type: 'services[web].ports[0].target' expected type 'uint32'"
    LIMIT = 'error while interpolating services.a.ulimits.memlock.soft: failed to cast to expected type: strconv.Atoi: parsing "__paasvar0__": invalid syntax'
    WAIT = '''services[worker].healthcheck.timeout' time: invalid duration "__paasvar0__"'''
    YES = "invalid boolean: __paasvar0__"

    def test_the_value_or_a_stand_in(self):
        for error, value, want in ((self.PORT, "8080", ("8080", "")), (self.PORT, None, ("1", "")), (self.PORT, "auto", ("1", "")), (self.TARGET, "80", ("80", None)),
                                   (self.LIMIT, "-1", ("-1", None)), (self.LIMIT, None, ("1", None)), (self.WAIT, "1m30s", ("1m30s", None)), (self.YES, "True", ("True", None)),
                                   (self.YES, None, ("false", None)), ('service "db" refers to undefined volume __paasvar0__', None, ("./data", "")),
                                   ("invalid size: '__paasvar0__'", "1.5g", ("1.5g", None)), ("something it takes now", "x-1", ("x-1", None))):
            self.assertEqual(cv.told("DATA", error, value, 0), want, (error, value))
        self.assertEqual(cv.told("APP_PORT", self.TARGET, None, 2), ("64003", "a port inside a container"), "no two that nobody has named are the same")

    def test_what_cannot_be_used_there(self):
        for error, value in ((self.TARGET, "http"), (self.LIMIT, "many"), (self.WAIT, "soon")):
            with self.assertRaisesRegex(cv.Unreadable, f"X is '{value}'"):
                cv.told("X", error, value, 0)
        with self.assertRaisesRegex(cv.Unreadable, "no value for X"):
            cv.told("X", "something else is wrong", None, 0)
        with self.assertRaisesRegex(cv.Unreadable, "no value for X|Compose needs"):
            cv.told("X", "something else is wrong", "two words", 0)


class Secret(unittest.TestCase):
    def test_which_names(self):
        for name in ("DB_PASSWORD", "POSTGRES_PASSWORD", "SECRET_KEY_BASE", "JWT_SECRET", "PG_PASS", "API_KEY", "REDIS_AUTH", "SALT", "APP_KEY", "ENCRYPTION_KEY", "AWS_SECRET_ACCESS_KEY",
                     "GITHUB_TOKEN", "NEXTAUTH_SECRET", "SMTP_PASSWORD", "DATABASE_URL"):
            self.assertTrue(cs.is_secret(name), name)
        for name in ("POSTGRES_USER", "DB_HOST", "NEXT_PUBLIC_API_KEY", "AWS_ACCESS_KEY_ID", "LOG_LEVEL", "TOKEN_EXPIRY", "SECRET_LENGTH", "PASSWORD_POLICY", "API_KEY_ENABLED",
                     "SMTP_HOST", "VAPID_PUBLIC_KEY", "TZ"):
            self.assertFalse(cs.is_secret(name), name)

    def test_what_stands_in_the_file_as_text(self):
        for setting, text in (("DB_PASSWORD", "hunter22"), ("DSN", "postgres://a:pw@db/x"), ("SENTRY", "https://key@o1.sentry.io/2"), ("SLACK_WEBHOOK", "https://hooks.example.org/T0/B0")):
            self.assertTrue(cs.literal(setting, text), setting)
        for setting, text in (("MYSQL_ALLOW_EMPTY_PASSWORD", "yes"), ("PASSWORD", ""), ("POSTGRES_PASSWORD", "/run/secrets/pw"), ("APP_URL", "http://app:3000"), ("LEVEL", "info")):
            self.assertFalse(cs.literal(setting, text), setting)

    def test_a_variable_is_secret_where_it_stands(self):
        self.assertEqual(cs.hidden("URL", f"postgres://{m('U')}:{m('P')}@{m('H')}/x"), ["P"])
        self.assertEqual(cs.hidden("POSTGRES_PASSWORD", m("PW")), ["PW"])
        self.assertEqual(cs.hidden("APP_SECRET", f"{m('ENV')}-{m('KEY')}"), ["ENV", "KEY"], "none of them says that it is one: both")
        self.assertEqual(cs.hidden("APP_SECRET", f"{m('ENV')}-{m('APP_KEY')}"), [])
        self.assertEqual(cs.hidden("LEVEL", m("PW")), [])

    def origins(self, shared=(), literals=(), **rows) -> dict:
        full = {n: {"default": d, "given": False} for n, d in rows.items()}
        cs.sources(full, set(shared), set(literals))
        self.full = full
        return {n: r["origin"] for n, r in full.items()}

    def test_only_what_the_parts_tell_each_other_gets_a_new_value(self):
        """REDIS_URL, PG_DATABASE_HOST and SMTP keys had random values up to 0.26, and the app found nothing there."""
        self.assertEqual(self.origins(DB_PASSWORD=None, SESSION_SECRET="changeme", REDIS_URL="redis://cache:6379", DATABASE_URL=None, SMTP_PASSWORD=None, STRIPE_API_KEY="",
                                      TLS_KEY=None, KEY_FILE="/run/key", EMPTY_TOKEN="", EMPTY_PASSWORD=""),
                         {"DB_PASSWORD": "made", "SESSION_SECRET": "made", "REDIS_URL": "default", "DATABASE_URL": "none", "SMTP_PASSWORD": "none", "STRIPE_API_KEY": "none",
                          "TLS_KEY": "none", "KEY_FILE": "default", "EMPTY_TOKEN": "none", "EMPTY_PASSWORD": "made"})
        self.assertEqual(self.origins(shared=["HUB_API_KEY"], HUB_API_KEY=None, OTHER_API_KEY=None), {"HUB_API_KEY": "made", "OTHER_API_KEY": "none"})
        self.assertEqual(self.origins(literals=["same"], PW="same"), {"PW": "default"}, "the command in the file has it as text")
        self.assertEqual(self.origins(JWT_PRIVATE_KEY="MC4C", SMTP_PASSWORD="mailpit", OPENAI_API_KEY="sk-demo", SMTP_RELAY_TOKEN="x"),
                         dict.fromkeys(("JWT_PRIVATE_KEY", "SMTP_PASSWORD", "OPENAI_API_KEY", "SMTP_RELAY_TOKEN"), "default"), "a random word is none of these")

    def test_one_default_is_one_secret(self):
        self.assertEqual(self.origins(DB_PASSWORD="pw", PG_PASS="pw", URL="postgres://app:pw@db/x", OTHER="q"), {"DB_PASSWORD": "made", "PG_PASS": "made", "URL": "default", "OTHER": "made"})
        self.assertEqual(self.full["PG_PASS"]["like"], "DB_PASSWORD")
        self.assertEqual(self.full["URL"]["default"], f"postgres://app:{m('DB_PASSWORD')}@db/x")
        rows = {n: {**r, "kind": "secret"} for n, r in self.full.items()}
        got = cs.filled({n: m(n) for n in rows}, rows, {})
        self.assertEqual(got["DB_PASSWORD"], got["PG_PASS"])
        self.assertEqual(got["URL"], f"postgres://app:{got['DB_PASSWORD']}@db/x")
        self.assertEqual(len({got["DB_PASSWORD"], got["OTHER"], "pw"}), 3)
        self.origins(S3_SECRET_ACCESS_KEY="miniosecret", MINIO_ROOT_PASSWORD="miniosecret")
        self.assertEqual(self.full["S3_SECRET_ACCESS_KEY"]["like"], "MINIO_ROOT_PASSWORD", "ours leads")

    def test_what_is_given_counts(self):
        rows = {"A": {"default": "pw", "given": True, "kind": "secret"}, "B": {"default": "pw", "given": False, "kind": "secret"}, "C": {"default": None, "given": False, "kind": "config", "value": "v"}}
        cs.sources(rows, set(), set())
        self.assertEqual((rows["A"]["origin"], rows["B"]["origin"], rows["B"]["like"]), ("given", "made", "A"))
        self.assertEqual(cs.filled({"X": m("A"), "Y": f"{m('B')}/{m('C')}"}, rows, {"A": "mine"}), {"X": "mine", "Y": "mine/v"})

    def test_the_shape_of_a_new_one(self):
        self.assertRegex(cs.made("0" * 64), "^[0-9a-f]{64}$")
        self.assertRegex(cs.made("base64:x"), "^base64:[A-Za-z0-9]{43}=$")
        self.assertRegex(cs.made(None, "set it: openssl rand -hex 16"), "^[0-9a-f]{32}$")
        self.assertRegex(cs.made(None, "openssl rand -base64 48"), "^[A-Za-z0-9]{64}$")
        self.assertEqual(len({cs.made("0000") for _ in range(20)}), 20)
        for _ in range(200):
            self.assertRegex(cs.made("changeme"), r"^(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])[A-Za-z0-9][A-Za-z0-9_-]{30}[A-Za-z0-9]$")


def compose2(cmd, src, extra_env=None):
    """What Compose 2 says where 5 is installed (R14-370): it reads the files of `env_file` or leaves them out, and cuts a size at its unit."""
    try:
        out = direct(cmd, src, extra_env)
    except pctl.PctlError as e:
        raise pctl.PctlError(re.sub(r"invalid size: '(__paasvar\d+)__'", r'strconv.ParseFloat: parsing "\1": invalid syntax', str(e))) from e
    if "--no-interpolate" in cmd or "json" not in cmd:
        return out
    data = json.loads(out)
    for f in [f for s in data["services"].values() for f in s.pop("env_file", ())]:
        if f.get("required") is not False:
            raise pctl.PctlError(f"env file {f['path']} not found: stat {f['path']}: no such file or directory")
    return json.dumps(data)


@unittest.skipUnless(compose_cli(), "needs the docker compose CLI")
class Reading(unittest.TestCase):
    """`docker compose config` reads the file, and wants to know some values itself."""
    compose = staticmethod(direct)

    def setUp(self):
        self.asked = []
        p = mock.patch.object(pctl, "sandboxed", lambda cmd, src, extra_env=None, text=None: self.asked.append((cmd, dict(extra_env or {}))) or self.compose(cmd, src, extra_env))
        p.start()
        self.addCleanup(p.stop)

    def plan(self, text: str, **opts) -> dict:
        opts = ci.with_values({"name": "x", **opts})
        data, vars_ = ci.parse(pctl, text, opts.get("values"))
        self.data = data
        return ci.plan(pctl, Ctx(), data, vars_, opts)

    def yaml(self, pl: dict) -> str:
        return pl["files"]["apps/x/compose.yaml"]

    def test_values_that_compose_needs_itself(self):
        """14 of 55 files of well-known projects could not be read up to 0.26."""
        text = """
services:
  web:
    image: ghcr.io/acme/web:${TAG:-1.2}${FLAVOUR}
    ports: ["${BIND:-127.0.0.1}:${PORT:-8080}:${INSIDE:-3000}", "${DEBUG_PORT}:9000"]
    environment: {PORT: "${INSIDE:-3000}", PUBLIC: "http://localhost:${PORT:-8080}"}
    tty: ${TTY:-true}
    volumes: ["${DATA:-./data}:/data"]
    ulimits: {nofile: {soft: "${FILES:-65536}", hard: "${FILES:-65536}"}}
    healthcheck: {test: "curl localhost:${INSIDE:-3000}", interval: "${EVERY:-20s}", retries: "${TRIES:-4}"}
    deploy: {resources: {limits: {memory: "${MEM:-300m}"}}}
"""
        pl = self.plan(text)
        y = self.yaml(pl)
        self.assertEqual((pl["port"], pl["memory"]), (3000, "300m"))
        self.assertIn('PUBLIC: "https://x.example.com"', y)              # http://localhost:8080, where the web publishes 8080
        self.assertIn("curl localhost:3000", y)
        self.assertIn('interval: "20s"', y)
        self.assertIn("nofile: 65536", y)
        self.assertIn('source: "web_data"', y)
        self.assertEqual(pl["services"][0]["image"], "ghcr.io/acme/web:1.2")
        self.assertNotRegex(json.dumps(pl["files"]), "paasvar|PAASVAR|\ue000")
        self.assertTrue(all(cmd[cmd.index("--env-file") + 1] == ".env" and set(env) <= {f"PAASVAR_{n}" for n in range(30)} for cmd, env in self.asked), "names of ours alone")
        self.assertEqual(self.plan(text, env="INSIDE=4000\nPORT=9000\nMEM=1g\nTAG=2")["port"], 4000)

    def test_a_port_nobody_has_named(self):
        pl = self.plan("services:\n  web:\n    image: a\n    ports: ['80:${INSIDE}']\n    environment: {PORT: '${INSIDE}'}\n")
        self.assertEqual([f["text"] for f in pl["findings"] if f["level"] == "block"],
                         ["INSIDE has no value, and the file needs one for a port inside a container: give it one"])
        self.assertNotIn("64001", self.yaml(pl), "what stood in for it gets nowhere else")
        self.assertIn('PORT: ""', self.yaml(pl))

    def test_a_value_compose_cannot_use(self):
        with self.assertRaisesRegex(ci.ImportError_, "INSIDE is 'http'"):
            self.plan("services:\n  web: {image: a, ports: ['80:${INSIDE}']}\n", values={"INSIDE": "http"})
        with self.assertRaisesRegex(ci.ImportError_, r"cannot read this file: .*undefined service \"db\""):
            self.plan("services:\n  web: {image: a, depends_on: [db]}\n")

    def test_profiles(self):
        text = "services:\n  web: {image: a, ports: ['80:80']}\n  tool: {image: b, profiles: [ops], environment: {T: '${TOOL_TOKEN}'}, ports: ['${TOOL_PORT}:1']}\n"
        pl = self.plan(text)
        self.assertEqual([s["service"] for s in pl["services"]], ["web"])
        self.assertTrue(any("tool (ops)" in f["text"] for f in pl["findings"]))
        self.assertEqual(pl["variables"], [], "nor its variables")
        pl = self.plan(text, values={"COMPOSE_PROFILES": "ops, dev"})
        self.assertEqual([s["service"] for s in pl["services"]], ["web", "tool"])
        with self.assertRaisesRegex(ci.ImportError_, "COMPOSE_PROFILES=ops"):
            self.plan("services:\n  tool: {image: b, profiles: [ops]}\n")
        clash = "services:\n  a: {image: a, profiles: [one], container_name: same}\n  b: {image: b, profiles: [two], container_name: same}\n"
        with self.assertRaisesRegex(ci.ImportError_, "one, two"):
            self.plan(clash)
        self.assertEqual([s["service"] for s in self.plan(clash, values={"COMPOSE_PROFILES": "two"})["services"]], ["b"])

    def test_the_order_of_the_file_and_the_web(self):
        """Compose gives the services by name: a database that comes first in the alphabet was taken for the web."""
        text = "services:\n  web: {image: langfuse/langfuse:3, ports: ['3000:3000']}\n  clickhouse: {image: clickhouse/clickhouse-server, ports: ['8123:8123']}\n"
        pl = self.plan(text)
        self.assertEqual(([s["service"] for s in pl["services"]], pl["route"], pl["port"]), (["web", "clickhouse"], "web", 3000))

    def test_the_files_of_env_file(self):
        text = "services:\n  web:\n    image: a\n    ports: ['80:80']\n    env_file: [./conf/web.env, {path: .env, required: false}]\n    environment: {A: here}\n"
        pl = self.plan(text)
        self.assertTrue([f for f in pl["findings"] if "conf/web.env for web" in f["text"] and "--env-file" in f["text"]], pl["findings"])
        pl = self.plan(text, env={"conf/web.env": "A=file\nAPI_TOKEN=abcdefgh\nLEVEL=info", ".env": "TZ=UTC"})
        y = self.yaml(pl)
        self.assertIn('A: "here"', y, "`environment` goes before `env_file`")
        self.assertIn('LEVEL: "info"', y)
        self.assertIn('TZ: "UTC"', y)
        self.assertNotIn("abcdefgh", json.dumps({k: v for k, v in pl.items() if not k.startswith("_")}), "a secret is not in the review")
        self.assertEqual(ci.secret_file_values(pl, {"API_TOKEN": "abcdefgh"}), {"API_TOKEN": "abcdefgh"})
        one = self.plan("services:\n  web: {image: a, ports: ['80:80'], env_file: .env.production}\n", env={"settings.txt": "LEVEL=info"})
        self.assertIn('LEVEL: "info"', self.yaml(one), "the only file that was given, whatever its name is here")

    def test_the_files_of_env_file_by_every_way_to_write_them(self):
        """Compose 2 leaves out one that is not required, without a word: the review said nothing of it either."""
        text = """
x-common: &common
  env_file: "./${WHERE:-conf}.env"
services:
  web: {<<: *common, image: a, ports: ['${PORT:-80}:80'], mem_limit: "${MEM:-512m}", command: "echo env_file: here"}
  one: {image: b, "env_file": [{path: ./one.env, required: false}]}
  two: {image: b, profiles: [later], env_file: two.env}
"""
        self.plan(text)
        self.assertEqual({n: [(f["path"], f.get("required") is not False) for f in s.get("env_file") or ()] for n, s in self.data["services"].items()},
                         {"web": [(f"{ci.PROJECT}/conf.env", True)], "one": [(f"{ci.PROJECT}/one.env", False)]})
        self.assertEqual(" ".join(self.data["services"]["web"]["command"]), "echo env_file: here")
        self.plan("services:\n  web: {image: a, ports: ['80:80'], env_file: [{path: x.env, required: false}]}\n")
        self.assertEqual([f["path"] for f in self.data["services"]["web"]["env_file"]], [f"{ci.PROJECT}/x.env"], "with no other that stops it")

    def test_a_part_of_an_images_name_is_no_secret(self):
        pl = self.plan("services:\n  web: {image: 'a:${APP_KEY:-v1}', ports: ['80:80']}\n")
        self.assertEqual([(v["name"], v["kind"], v["value"]) for v in pl["variables"]], [("APP_KEY", "config", "v1")])
        self.assertEqual([s["image"] for s in pl["services"]], ["a:v1"])

    def test_what_the_file_asks_for_and_nothing_here_needs(self):
        pl = self.plan("services:\n  web: {image: a, ports: ['80:80'], labels: {x: '${ACK:?this file is old}'}}\n")
        self.assertFalse(pl["blocked"] and any("ACK" in f["text"] for f in pl["findings"] if f["level"] == "block"), pl["findings"])
        self.assertTrue(any("ACK" in f["text"] and "this file is old" in f["text"] for f in pl["findings"]), pl["findings"])


class ReadingWithCompose2(Reading):
    """Ubuntu's own docker-compose-v2, and many a server that has Docker already."""
    compose = staticmethod(compose2)


class Plan(unittest.TestCase):
    """The plan on Compose's own JSON model."""

    def plan(self, services: dict, vars_: dict | None = None, volumes=None, images=None, **opts) -> dict:
        services = {n: {"image": "a:1", **s} for n, s in services.items()}
        vars_ = {n: {"default": None, "required": False, **v} for n, v in (vars_ or {}).items()}
        self.pl = pl = ci.plan(pctl, Ctx(), {"services": services, "volumes": volumes or {}}, vars_, {"name": "x", **opts}, images)
        self.yaml, self.toml = (pl["files"][f"apps/x/{f}"] for f in ("compose.yaml", "paas.toml"))
        self.said = [f"{f['level']} {f['service'] or '-'}: {f['text']}" for f in pl["findings"]]
        return pl

    def test_every_name_of_the_file_leads_to_the_service(self):
        """Its old name was replaced in the values of the others up to 0.26: also in `https://my-app.example.com`, and not in their commands."""
        self.plan({"my-app": {"ports": [{"target": 80}], "container_name": "the_app", "hostname": "app.example.org", "networks": {"n": {"aliases": ["front"]}}},
                   "job": {"environment": {"A": "http://my-app:80", "B": "https://my-app.example.com"}, "command": ["wait-for", "the_app:80"]}})
        self.assertIn('A: "http://my-app:80"\n      B: "https://my-app.example.com"', self.yaml)
        self.assertIn('hostname: "app.example.org"', self.yaml)
        aliases = re.search(r'aliases:\n((?: +- ".*"\n)+)', self.yaml).group(1)
        self.assertEqual(re.findall('"(.*)"', aliases), ["my-app", "the_app", "app.example.org", "front"])

    def test_a_name_that_two_have(self):
        self.plan({"a": {"ports": [{"target": 80}], "container_name": "b"}, "b": {}})
        self.assertNotIn("aliases", self.yaml)
        self.assertTrue([s for s in self.said if s.startswith("warn a: is not reached as 'b' here")], self.said)

    def test_the_apps_own_address(self):
        """BookStack was live, and sent every browser to http://localhost:8080/login (up to 0.26)."""
        web = {"ports": [{"target": 80, "published": "8080"}, {"target": 443, "published": "443"}], "environment": {
            "APP_URL": m("APP_URL"), "url": "http://localhost:8080", "HOST_NAME": "localhost:8080", "MAIL": "from http://127.0.0.1:8080/x, or https://localhost",
            "OTHER": "http://localhost:9000", "WORDS": "http://localhost:80801 http://localhost.example.com:8080", "PLAIN": "http://localhost",
            "INTERNAL_URL": "http://localhost:8080"}, "healthcheck": {"test": ["CMD", "curl", "-f", "http://localhost:8080/up"]}}
        self.plan({"web": web, "api": {"environment": {"FRONT": "http://localhost:8080"}}}, {"APP_URL": {"default": "http://localhost:8080"}})
        env = dict(re.findall(r'^      (\w+): "(.*)"$', self.yaml.replace("start_period", "start-period"), re.M))
        self.assertEqual(env, {"APP_URL": "https://x.example.com", "url": "https://x.example.com", "HOST_NAME": "x.example.com",
                               "MAIL": "from https://x.example.com/x, or https://x.example.com", "FRONT": "https://x.example.com",
                               "OTHER": "http://localhost:9000", "WORDS": "http://localhost:80801 http://localhost.example.com:8080", "PLAIN": "http://localhost",
                               "INTERNAL_URL": "http://localhost:8080"})
        self.assertIn('"http://localhost:8080/up"', self.yaml)                 # asked inside the container
        [told] = [s for s in self.said if "the app's own address" in s]
        self.assertIn("APP_URL (web) is https://x.example.com,", told)
        self.assertIn("FRONT (api) is https://x.example.com. An environment that you add later needs its own", told)
        self.assertEqual([v["value"] for v in self.pl["variables"] if v["name"] == "APP_URL"], ["https://x.example.com"])
        self.assertNotIn(".variables]\n", self.toml)

    def test_each_environment_has_an_address_of_its_own(self):
        web = {"ports": [{"target": 80, "published": "8080"}], "environment": {"APP_URL": "http://localhost:8080"}}
        both = {"environments": ["production", "staging"], "hosts": {"production": ["shop.example.com"], "staging": ["new.example.com"]}}
        self.plan({"web": web}, **both)
        self.assertIn('APP_URL: "https://shop.example.com"', self.yaml)
        self.assertEqual(tomllib.loads(self.toml)["env"]["staging"]["variables"], {"APP_URL": "https://new.example.com"})
        self.assertNotIn("variables", tomllib.loads(self.toml)["env"]["production"])
        self.assertFalse([s for s in self.said if "write your own" in s], self.said)
        self.plan({"web": web, "api": {"environment": {"FRONT": "http://localhost:8080", "APP_URL": "http://localhost:8080"}}}, **both)
        self.assertNotIn("variables", tomllib.loads(self.toml)["env"]["staging"])        # they are for the service that visitors come to
        self.assertTrue([s for s in self.said if "For staging write your own into the app: APP_URL and FRONT." in s], self.said)

    def test_a_folder_that_two_services_share_is_one_volume(self):
        """Mastodon's web and sidekiq both have ./public/system. They were two volumes up to 0.26: what one stored, the other never saw."""
        shared = {"type": "bind", "source": "public/system", "target": "/app/public"}
        self.plan({"web": {"ports": [{"target": 80}], "volumes": [shared, {"type": "bind", "source": "public/system/cache", "target": "/cache"}]},
                   "sidekiq": {"volumes": [{**shared, "target": "/data"}]}, "db": {"volumes": [{"type": "bind", "source": "pg", "target": "/var/lib/postgresql"}]}})
        self.assertEqual(re.findall('source: "(.*)"', self.yaml), ["system", "web_cache", "system", "db_postgresql"])
        self.assertTrue([s for s in self.said if "public/system/cache" in s and s.startswith("warn")], self.said)
        self.assertNotIn("read_only: true", self.yaml.partition("volumes:")[2])
        self.plan({"web": {"ports": [{"target": 80}], "volumes": [{**shared, "read_only": True}]}, "sidekiq": {"volumes": [shared]}})
        self.assertEqual(self.yaml.partition("volumes:")[2].count("read_only: true"), 1, "one of them may only read it")

    def test_a_folder_in_its_persons_home(self):
        """`~/.memos` in the file; `~` leads to /nonexistent for whoever reads the file here, and the review named that."""
        self.plan({"web": {"ports": [{"target": 80}], "volumes": [{"type": "bind", "source": "/nonexistent/.memos", "target": "/var/opt/memos"},
                                                                  {"type": "bind", "source": "/compose-project/data", "target": "/data"}]}})
        [told] = [s for s in self.said if "start empty" in s]
        self.assertIn("~/.memos is 'web_memos' (web) and ./data is 'web_data' (web)", told)

    def test_folders_of_the_server(self):
        self.plan({"web": {"ports": [{"target": 80}], "volumes": [{"type": "bind", "source": s, "target": "/x"} for s in ("/var/run/docker.sock",)]},
                   "agent": {"volumes": [{"type": "bind", "source": "/", "target": "/host"}]}, "null": {"volumes": [{"type": "bind", "source": "/dev/null", "target": "/etc/x"}]}})
        self.assertEqual(len([s for s in self.said if s.startswith("block web:") and "Docker" in s]), 1, self.said)
        self.assertTrue([s for s in self.said if s.startswith("block agent:")], self.said)
        self.assertFalse([s for s in self.said if s.startswith("block null")], self.said)
        self.plan({"web": {"ports": [{"target": 80}], "volumes": [{"type": "bind", "source": "/dev/urandom", "target": "/dev/random", "read_only": True}]}})
        self.assertEqual([s for s in self.said if "urandom" in s], ["info web: mounts /dev/urandom at /dev/random: not imported, a container has both"])
        self.assertFalse(self.pl["blocked"], "Metabase's own file")
        self.assertNotIn("/dev/", self.yaml.partition("tmpfs")[0].partition("volumes:")[2])
        self.plan({"web": {"ports": [{"target": 80}], "volumes": [{"type": "bind", "source": "/dev/urandom", "target": "/data"}]}})
        self.assertTrue(self.pl["blocked"], "a device of the server at any other place")

    def test_a_secret_in_a_command_is_read_when_it_runs(self):
        """Redis with `--requirepass ${REDIS_PASSWORD}` ran with an empty password up to 0.26, or had it in compose.yaml as plain text."""
        self.plan({"web": {"ports": [{"target": 80}], "environment": {"REDIS_PASSWORD": m("PW")}},
                   "redis": {"image": "redis:7", "command": ["redis-server", "--requirepass", m("PW"), "--save", "60 1"],
                             "healthcheck": {"test": ["CMD", "redis-cli", "-a", m("PW"), "ping"]}}}, {"PW": {"default": "changeme"}}, values={"PW": "top-secret-1"})
        self.assertNotIn("top-secret-1", self.yaml + self.toml + json.dumps(self.said))
        self.assertIn("exec redis-server --requirepass", self.yaml.replace("\\\"", '"').replace("'", ""))
        self.assertIn("$$PW", self.yaml.replace("{", "").replace("}", ""))
        self.assertIn('"CMD-SHELL"', self.yaml)
        self.assertEqual({k: v for k, v in self.pl["secrets_env"].items() if v == "PW"}, {"web.REDIS_PASSWORD": "PW", "redis.PW": "PW"})

    def test_what_a_shell_reads_there(self):
        """Any password, also one with a space or a quote in it, is the one word that it is in the file."""
        self.plan({"web": {"ports": [{"target": 80}]}, "a": {"command": ["serve", f"--pw={m('APP_PASSWORD')}", "it's"]},
                   "b": {"command": ["sh", "-c", f"x '{m('PW')}' \"{m('PW')}\" {m('PW')}"]}}, {"PW": {"default": "changeme"}, "APP_PASSWORD": {}}, kinds={"PW": "secret"})
        with tempfile.TemporaryDirectory() as td:
            for name, words in (("serve", ["--pw=a b'c\"$d", "it's"]), ("x", ["a b'c\"$d", "a b'c\"$d", "a", "b'c\"$d"])):
                Path(td, name).write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
                Path(td, name).chmod(0o755)
                service = "a" if name == "serve" else "b"
                said = re.search(rf"^  {service}:\n(?:    .*\n)*?    entrypoint:\n((?:      - .*\n)+)", self.yaml, re.M).group(1)
                argv = [json.loads(x).replace("$$", "$") for x in re.findall(r"- (.*)", said)]
                got = subprocess.run(argv, env={"PATH": f"{td}:/usr/bin:/bin", **dict.fromkeys(("PW", "APP_PASSWORD"), "a b'c\"$d")}, capture_output=True, text=True)
                self.assertEqual((got.returncode, got.stdout.splitlines()), (0, words), (argv, got.stderr))

    def test_what_it_asks_for_and_has_here_anyway(self):
        self.plan({"web": {"ports": [{"target": 80}], "security_opt": ["no-new-privileges:true"], "network_mode": "bridge", "cap_add": ["CHOWN"], "ipc": "private"}})
        self.assertFalse([s for s in self.said if s.startswith("block")], self.said)
        self.plan({"web": {"ports": [{"target": 80}], "security_opt": ["seccomp:unconfined"], "network_mode": "host", "cap_add": ["NET_ADMIN"], "ipc": "host"}})
        self.assertEqual(sorted(s.split(":")[1].split()[-1] for s in self.said if s.startswith("block")), ["cap_add", "ipc", "network_mode", "security_opt"], self.said)

    def test_a_providers_key_is_asked_for_and_never_made_up(self):
        """Two services get it under one name: that is one key of the provider's, nothing that they tell each other."""
        env = {"environment": {"OPENAI_API_KEY": m("OPENAI_API_KEY"), "TOKEN_A": m("HUB_API_KEY")}}
        self.plan({"web": {"ports": [{"target": 80}], **env}, "worker": {"environment": {"OPENAI_API_KEY": m("OPENAI_API_KEY"), "TOKEN_B": m("HUB_API_KEY")}}},
                  {"OPENAI_API_KEY": {}, "HUB_API_KEY": {}})
        self.assertEqual({v["name"]: v["origin"] for v in self.pl["variables"]}, {"OPENAI_API_KEY": "none", "HUB_API_KEY": "made"})

    def test_one_name_with_two_values(self):
        """An API and a database that both read PASSWORD, and mean two of them: up to 0.26 "rename one", which nobody can in somebody else's image."""
        self.plan({"api": {"ports": [{"target": 80}], "environment": {"PASSWORD": m("API_PW"), "BOTH": m("KEY_PASS")}},
                   "db": {"environment": {"PASSWORD": m("DB_PW"), "BOTH": m("KEY_PASS")}}}, {"API_PW": {}, "DB_PW": {}, "KEY_PASS": {}})
        self.assertFalse(self.pl["blocked"] and [s for s in self.said if s.startswith("block")], self.said)
        self.assertEqual(self.pl["secrets_env"], {"api.PASSWORD": "API_PW", "db.PASSWORD": "DB_PW", "BOTH": "KEY_PASS"})
        self.assertIn('secrets_for = ["api", "db"]', self.toml)
        self.plan({"api": {"ports": [{"target": 80}], "environment": {"DB_PASSWORD": "one-pw"}}, "db": {"environment": {"DB_PASSWORD": "other-pw"}},
                   "db2": {"environment": {"DB_PASSWORD": "third-pw"}}, "job": {"environment": {"DB_PASSWORD": "one-pw"}}})
        keys = self.pl["secrets_env"]
        values = ci.secret_file_values(self.pl, {})
        self.assertEqual({n: values[keys[f"{n}.DB_PASSWORD"]] for n in ("api", "db", "db2", "job")}, {"api": "one-pw", "db": "other-pw", "db2": "third-pw", "job": "one-pw"})

    def test_a_required_value(self):
        self.plan({"web": {"ports": [{"target": 80}], "environment": {"DOMAIN": m("DOMAIN"), "KEY_PASS": m("KEY_PASS")}}},
                  {"DOMAIN": {"required": True, "says": "the name of your site"}, "KEY_PASS": {"required": True, "says": "openssl rand -hex 32"}})
        self.assertEqual([s for s in self.said if s.startswith("block")], [s for s in self.said if "DOMAIN" in s and "the name of your site" in s])
        self.assertRegex(ci.secret_file_values(self.pl, {})["KEY_PASS"], "^[0-9a-f]{64}$")

    def test_health_checks(self):
        def written(hc) -> str:
            self.plan({"web": {"ports": [{"target": 80}], "healthcheck": hc}})
            return self.yaml.partition("healthcheck:")[2]
        self.assertRegex(written({"test": ["CMD", "true"], "retries": 30, "interval": "10s"}), r'interval: "30s"[^:]*\n(.*\n)*.*retries: 10')
        self.assertRegex(written({"test": ["CMD", "true"], "retries": 5, "interval": "10s"}), r'interval: "10s"[^:]*\n(.*\n)*.*retries: 5')
        self.assertIn("127.0.0.1:80", written({"test": ["NONE"]}), "visitors go to it: the platform has to know")
        self.plan({"web": {"ports": [{"target": 80}]}, "job": {"healthcheck": {"disable": True}}})
        self.assertIn('- "NONE"', self.yaml.partition("  job:")[2])

    def test_a_first_start_may_take_longer_than_the_file_expects(self):
        """Twenty's check gives up after 100 seconds, and its first start took 111 in the lab (R14-281)."""
        def of(**hc) -> dict:
            self.plan({"web": {"ports": [{"target": 80}], "healthcheck": {"test": ["CMD", "true"], **hc}}})
            return dict(re.findall(r'^      (interval|start_period|start_interval|retries): "?([\w.]+)"?$', self.yaml, re.M))
        for hc, want in (({"interval": "5s", "retries": 20}, {"interval": "10s", "retries": "10", "start_period": "80s"}),
                         ({"interval": "1s", "retries": 5, "start_period": "3s"}, {"interval": "5s", "retries": "5", "start_period": "155s", "start_interval": "1s"}),
                         ({"interval": "0.2s", "retries": 5}, {"interval": "5s", "retries": "5", "start_period": "155s", "start_interval": "0.5s"}),
                         ({"interval": "2s", "retries": 5, "start_interval": "3s"}, {"interval": "5s", "retries": "5", "start_period": "155s", "start_interval": "3s"}),
                         ({}, {"start_period": "90s"}), ({"interval": "20s"}, {"interval": "20s", "start_period": "120s"})):
            with self.subTest(hc):
                self.assertEqual(of(**hc), want)
                self.assertTrue([s for s in self.said if "web says does not end the deploy within the first 3 minutes" in s], self.said)
        for hc in ({"interval": "30s", "retries": 6}, {"interval": "10s", "retries": 3, "start_period": "150s"}, {"interval": "5s", "retries": 5, "start_period": "10m"}):
            with self.subTest(hc):
                self.assertIn(of(**hc).get("start_period"), (None, hc.get("start_period"), "300s"))
                self.assertFalse([s for s in self.said if "a first start" in s], self.said)
        self.plan({"web": {"ports": [{"target": 80}]}, "db": {"healthcheck": {"test": ["CMD", "true"], "interval": "5s"}}, "q": {"healthcheck": {"test": ["CMD", "true"]}}})
        self.assertTrue([s for s in self.said if "the health check of db and q says" in s], self.said)

    def test_memory_in_a_folder(self):
        self.plan({"web": {"ports": [{"target": 80}], "tmpfs": ["/tmp", "/run:size=8m"], "shm_size": "268435456"}})
        self.assertIn('"/dev/shm:size=256m"', self.yaml)
        self.assertIn('"/run:size=8m,uid=10001,gid=10001"', self.yaml)      # else it is the folder of the image, root's (R14-284)
        self.assertIn('"/tmp"', self.yaml)                                 # everybody's, whoever it belongs to

    def test_what_is_left_out_is_said(self):
        self.plan({"web": {"ports": [{"target": 80}], "ulimits": {"nofile": 2000000, "memlock": -1}, "stop_grace_period": "10m0s", "sysctls": {"net.core.somaxconn": 1024}, "restart": "always"}})
        self.assertIn("nofile: 524288", self.yaml)
        self.assertIn('stop_grace_period: "120s"', self.yaml)
        self.assertTrue(any("memlock" in s for s in self.said))
        self.assertTrue(any("600 seconds" in s for s in self.said))
        self.assertTrue(any("sysctls" in s for s in self.said), self.said)


if __name__ == "__main__":
    unittest.main()
