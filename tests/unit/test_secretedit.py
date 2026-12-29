"""An app's secrets after its launch (`pctl secrets list | set | unset`, docs/onboarding.md): the change is a signed commit like a
setting, no value is shown or named where the encrypted file would hide it, and what could not reach the app is refused first."""
import io
import os
import subprocess
import sys
import tomllib
import types
import unittest
from pathlib import Path
from unittest import mock

import test_envclone as te
from test_envclone import git, pctl

import appsecrets
import cli
import cmd_apps
import desired
import onboarding
import secretedit as se

PEM = "-----BEGIN " "PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"


class Piped(io.StringIO):
    """Standard input that is a pipe, or (tty) a terminal."""

    def __init__(self, data: bytes = b"", tty: bool = False):
        super().__init__()
        self.buffer, self.tty = io.BytesIO(data), tty

    def isatty(self) -> bool:
        return self.tty


class Layout(unittest.TestCase):
    """A standalone layout: shop/production has three secrets, sealed to this server's key."""

    def setUp(self):
        te.ProposeAndApply.setUp(self)

    def in_git(self, rel: str) -> bytes:
        return subprocess.run(["git", "show", f"main:{rel}"], cwd=self.origin, check=True, capture_output=True).stdout

    def opened(self, env: str = "production") -> dict:
        return pctl.decrypt_secrets(self.ctx, self.in_git(f"apps/shop/secrets.{env}.env.age"), f"shop/{env}")

    def set(self, env: str = "production", **put) -> dict:
        r = se.change(pctl, self.ctx, "shop", env, put, [], "root")
        git("pull", "-q", cwd=self.ctx.repo)                             # what reconcile does with it
        return r


class Server(Layout):
    def test_a_new_value_is_a_signed_commit_that_tells_no_name_and_no_value(self):
        before = self.opened()
        r = self.set(STRIPE_SECRET_KEY="sk_test_the_new_one", MAIL_TOKEN="fresh-token")
        self.assertEqual(self.opened(), {**before, "STRIPE_SECRET_KEY": "sk_test_the_new_one", "MAIL_TOKEN": "fresh-token"})
        self.assertEqual((r["set"], r["removed"], r["files"]), (["MAIL_TOKEN", "STRIPE_SECRET_KEY"], [], ["apps/shop/secrets.production.env.age"]))
        self.assertEqual(self.runs[-1][-1], "reconcile")
        message = git("log", "-1", "--format=%B", "main", cwd=self.origin)
        self.assertIn("shop/production: 2 secrets set by root", message)
        self.assertEqual(self.events[-1], ("app.secrets_changed", {"app": "shop", "env": "production", "set": 2, "removed": 0,
                                                                   "commit": r["commit"][:12], "by": "root"}))
        for told in (message, str(self.events), str(r), se.said(r)):
            self.assertNotIn("sk_test_the_new_one", told)
        self.assertNotIn("STRIPE", message + str(self.events))
        allowed = self.t / "allowed"
        allowed.write_text("host@test " + " ".join(self.key.with_suffix(".pub").read_text().split()[:2]) + "\n")
        v = subprocess.run(["git", "-c", "gpg.format=ssh", "-c", f"gpg.ssh.allowedSignersFile={allowed}", "verify-commit", r["commit"]],
                           cwd=self.origin, capture_output=True, text=True,
                           env={**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"})
        self.assertEqual(v.returncode, 0, v.stderr)

    def qa(self) -> dict:
        """A second environment, which has no secret yet; -> what it says in Git from now on."""
        toml = self.ctx.repo / "apps" / "shop" / "paas.toml"
        toml.write_text(te.PAAS + '\n[env.qa]\nhosts = ["qa.example.net"]\n')
        git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "qa", cwd=self.ctx.repo)
        git("push", "-q", "origin", "HEAD:main", cwd=self.ctx.repo)
        return lambda: tomllib.loads(self.in_git("apps/shop/paas.toml").decode())["env"]["qa"]

    def unset(self, env: str, *names: str) -> dict:
        r = se.change(pctl, self.ctx, "shop", env, {}, list(names), "root")
        git("pull", "-q", cwd=self.ctx.repo)
        return r

    def test_the_first_secret_of_an_environment_is_named_in_its_settings(self):
        now = self.qa()
        self.assertEqual(se.look(pctl, self.ctx, "shop", "qa")["names"], [])
        r = self.set("qa", API_KEY="one")
        self.assertEqual(r["files"], ["apps/shop/paas.toml", "apps/shop/secrets.qa.env.age"])
        d = tomllib.loads(self.in_git("apps/shop/paas.toml").decode())
        self.assertEqual(d["env"]["qa"], {"hosts": ["qa.example.net"], "secrets": "secrets.qa.env.age", "secrets_env": {"API_KEY": "API_KEY"}})
        self.assertEqual(d["env"]["production"], tomllib.loads(te.PAAS)["env"]["production"])
        self.assertEqual(self.opened("qa"), {"API_KEY": "one"})
        # what is a variable once stays the way of this environment: a second one is, and one that goes takes its line along
        self.assertNotIn("files_only", self.set("qa", SMTP_PASSWORD="it's"))
        self.assertEqual(now()["secrets_env"], {"API_KEY": "API_KEY", "SMTP_PASSWORD": "SMTP_PASSWORD"})
        self.unset("qa", "API_KEY")
        self.assertEqual(now()["secrets_env"], {"SMTP_PASSWORD": "SMTP_PASSWORD"})
        self.unset("qa", "SMTP_PASSWORD")
        self.assertEqual(now(), {"hosts": ["qa.example.net"], "secrets": "secrets.qa.env.age"})
        self.assertEqual(self.opened("qa"), {})

    def test_an_app_that_reads_files_gets_a_file_and_is_told(self):
        r = self.set("production", NEW_KEY="n")
        self.assertEqual(r["files_only"], ["NEW_KEY"])
        self.assertIn("As a file only (/run/secrets), like its other secrets; secrets_env in paas.toml makes a variable: NEW_KEY", se.said(r))

    def test_a_name_compose_yaml_sets_itself_would_hide_the_secret(self):
        self.qa()
        real = pctl.build_spec

        def with_env(*a, **kw):
            s = real(*a, **kw)
            s["compose"]["services"]["web"].setdefault("environment", {})["API_KEY"] = "in the open"
            return s
        with mock.patch.object(pctl, "build_spec", with_env), self.assertRaisesRegex(pctl.PctlError, "compose.yaml gives the app API_KEY itself"):
            se.plan(pctl, self.ctx, "shop", "qa", {"API_KEY": "x"}, [])

    def test_what_the_platforms_policy_refuses_is_not_committed(self):
        real = pctl.build_spec
        pctl.build_spec = lambda *a, **k: {**real(*a, **k), "violations": ["service web: runs as root and cannot read a secret"]}
        head = git("rev-parse", "main", cwd=self.origin)
        with self.assertRaisesRegex(pctl.PctlError, "policy refuses it: service web: runs as root"):
            self.set(API_KEY="one")
        self.assertEqual(git("rev-parse", "main", cwd=self.origin), head)

    def test_one_that_goes_and_one_that_is_not_there(self):
        r = se.change(pctl, self.ctx, "shop", "production", {}, ["NOTE"], "root")
        self.assertNotIn("NOTE", self.opened())
        self.assertIn("shop/production: 1 secret removed by root", git("log", "-1", "--format=%s", "main", cwd=self.origin))
        self.assertIn("NOTE removed", se.said(r))
        with self.assertRaisesRegex(pctl.PctlError, "has no secret NOPE"):
            se.plan(pctl, self.ctx, "shop", "production", {}, ["NOPE"])

    def test_what_an_app_would_never_see_or_not_start_with_is_refused(self):
        for name, why in (("DATABASE_URL", "from the binding DATABASE_URL"), ("CACHE_URL", "from the binding CACHE_URL"),
                          ("APP_ENV", "from the variable APP_ENV")):
            with self.assertRaisesRegex(pctl.PctlError, why):
                se.plan(pctl, self.ctx, "shop", "production", {name: "x"}, [])
        toml = self.ctx.repo / "apps" / "shop" / "paas.toml"
        toml.write_text(te.PAAS.replace("replicas = 2\n", 'replicas = 2\nsecrets_env = { STRIPE_API_KEY = "STRIPE_SECRET_KEY" }\n'))
        with self.assertRaisesRegex(pctl.PctlError, "gives the app STRIPE_SECRET_KEY as STRIPE_API_KEY: take that line out first"):
            se.plan(pctl, self.ctx, "shop", "production", {}, ["STRIPE_SECRET_KEY"])
        self.assertEqual(se.plan(pctl, self.ctx, "shop", "production", {"STRIPE_SECRET_KEY": "it's"}, [])["set"], ["STRIPE_SECRET_KEY"])
        self.assertIn("(also the variable STRIPE_API_KEY)", se.human(se.look(pctl, self.ctx, "shop", "production")))

    def test_a_variable_of_one_service_alone(self):
        """`web.NOTE = "NOTE"`: its line goes with the secret, and compose.yaml hides it only where it sets the same one in that service."""
        toml = self.ctx.repo / "apps" / "shop" / "paas.toml"
        toml.write_text(te.PAAS.replace("replicas = 2\n", 'replicas = 2\nsecrets_env = { "web.NOTE" = "NOTE", "web.PAY_KEY" = "STRIPE_SECRET_KEY" }\n'))
        self.assertEqual(se.plan(pctl, self.ctx, "shop", "production", {}, ["NOTE"])["removed"], ["NOTE"])
        with self.assertRaisesRegex(pctl.PctlError, "gives the app STRIPE_SECRET_KEY as web.PAY_KEY: take that line out first"):
            se.plan(pctl, self.ctx, "shop", "production", {}, ["STRIPE_SECRET_KEY"])
        real = pctl.build_spec

        def with_env(*a, **kw):
            s = real(*a, **kw)
            s["compose"]["services"]["web"].setdefault("environment", {})["PAY_KEY"] = "in the open"
            return s
        with mock.patch.object(pctl, "build_spec", with_env), self.assertRaisesRegex(pctl.PctlError, "compose.yaml gives the app .*PAY_KEY itself"):
            se.plan(pctl, self.ctx, "shop", "production", {"STRIPE_SECRET_KEY": "x"}, [])

    def test_names_and_values_that_are_none(self):
        P = pctl.PctlError
        for put, why in (({"lower": "x"}, "capital letters"), ({"PAAS_SCOPE": "x"}, "not a secret's name"), ({"A": ""}, "a value of 1 to"),
                         ({"A": "x" * (se.MAX_VALUE + 1)}, "a value of 1 to"), ({"A": PEM}, "A: a secret is one line of text"),
                         ({"NOTE": "quoted value"}, "nothing to change")):
            with self.assertRaisesRegex(P, why):
                se.plan(pctl, self.ctx, "shop", "production", put, [])
        with self.assertRaisesRegex(P, "previews never get"):
            se.look(pctl, self.ctx, "shop", "preview")
        with self.assertRaisesRegex(P, "no environment 'qa'"):
            se.look(pctl, self.ctx, "shop", "qa")

    def test_a_server_that_does_not_sign_writes_the_files_for_the_owner(self):
        pctl.gitops_status = lambda ctx: {"repo": {"kind": "remote"}, "signers": [], "reconcile_paused": False}
        head = git("rev-parse", "main", cwd=self.origin)
        with self.assertRaisesRegex(pctl.PctlError, "does not sign") as e:
            self.set(API_KEY="one")
        self.assertIn("--out DIR", e.exception.hint)
        out = self.t / "new"
        r = se.change(pctl, self.ctx, "shop", "production", {"API_KEY": "one"}, [], "root", out)
        self.assertEqual([f.name for f in out.iterdir()], ["secrets.production.env.age"])
        self.assertEqual(pctl.decrypt_secrets(self.ctx, (out / "secrets.production.env.age").read_bytes(), "shop/production")["API_KEY"], "one")
        self.assertIn("not committed", se.said(r))
        self.assertEqual((git("rev-parse", "main", cwd=self.origin), self.runs), (head, []))

    def test_a_file_that_changed_in_git_meanwhile_is_not_overwritten(self):
        pl = se.plan(pctl, self.ctx, "shop", "production", {"API_KEY": "one"}, [])
        self.set(OTHER="two")
        with self.assertRaisesRegex(se.appsettings.SettingsError, "a newer apps/shop/secrets.production.env.age"):
            se.appsettings.commit_and_reconcile(pctl, self.ctx, pl["files"], pl["base"], "m", "w", "paas-settings-shop")

    def test_the_list_names_them_and_says_whether_they_are_live(self):
        r = se.look(pctl, self.ctx, "shop", "production")
        self.assertEqual([n["name"] for n in r["names"]], ["DATABASE_URL", "NOTE", "STRIPE_SECRET_KEY"])
        self.assertIsNone(r["live"])                                                     # nothing runs
        self.assertNotIn("sk_live", str(r) + se.human(r))
        sealed = (self.ctx.repo / "apps" / "shop" / "secrets.production.env.age").read_bytes()
        with mock.patch.object(self.ctx, "active", lambda a, e: {"release": "r1"}):
            for have, live in ((pctl.sha256_hex(sealed), True), ("0" * 64, False)):
                with mock.patch.object(pctl, "stored_spec", lambda *a, have=have: {"secrets_sha256": have}):
                    r = se.look(pctl, self.ctx, "shop", "production")
                    self.assertEqual((r["live"], "another version of this file" in se.human(r)), (live, not live))

    def test_the_command(self):
        said = []
        emit = lambda data, human=None: said.append((data, human))  # noqa: E731

        def run(*words, stdin=b"", tty=False):
            args = cli.build_parser().parse_args(["secrets", *words])
            with mock.patch.object(sys, "stdin", Piped(stdin, tty)):
                return cmd_apps.cmd_secrets(self.ctx, args, emit, "admin", "root")
        self.enterContext(mock.patch.object(cmd_apps, "pctl", pctl))
        self.enterContext(mock.patch.object(cli, "pctl", pctl))
        self.enterContext(mock.patch.object(desired, "newest", lambda p, ctx: git("pull", "-q", cwd=ctx.repo) and "" or ""))
        run("list", "shop", "production")
        self.assertIn("shop/production: 3 secrets in apps/shop/secrets.production.env.age", said[-1][1])
        run("set", "shop", "production", "API_KEY", stdin=b"one\n")
        run("set", "shop", "production", stdin=b"# from a file\nTWO=2\nTHREE='3'\n")          # two in a row: the second goes by the first's commit
        run("unset", "shop", "production", "NOTE")
        self.assertEqual({k: v for k, v in self.opened().items() if len(k) < 8}, {"API_KEY": "one", "TWO": "2", "THREE": "3"})
        for words, tty in ((("set", "shop", "production"), True), (("unset", "shop", "production"), False), (("list", "shop"), False),
                           (("list", "shop", "production", "API_KEY"), False), (("set", "shop"), False),
                           (("encrypt", "--scope", "shop/production"), False), (("encrypt", "shop", "production", "A"), False)):
            with self.assertRaisesRegex(pctl.PctlError, f"pctl secrets {words[0]} ", msg=words):
                run(*words, tty=tty)
        with mock.patch.object(desired, "newest", lambda p, ctx: "Git's newest commit was not taken (it is not signed)"), \
                self.assertRaisesRegex(pctl.PctlError, "not signed"):
            run("set", "shop", "production", "API_KEY", stdin=b"two")
        self.assertEqual(self.opened()["API_KEY"], "one")


class ForAnOwnerWhoCommits(Layout):
    """`pctl secrets encrypt`: the file of an app that is launched by a commit of the owner's. The command that Bridge showed for it
    worked nowhere: on the owner's computer there is no pctl, on the server no keys/recipients.txt in the directory a person is in."""

    def encrypt(self, *words, stdin=b"", tty=True, answers=()):
        said, given = [], iter(answers)
        args = cli.build_parser().parse_args(["secrets", "encrypt", *words])
        with mock.patch.object(sys, "stdin", Piped(stdin, tty)), mock.patch("getpass.getpass", lambda *a, **k: next(given)), \
                mock.patch.object(cmd_apps, "pctl", pctl):
            cmd_apps.cmd_secrets(self.ctx, args, lambda d, words=None: said.append((d, words)), "admin", "root")
        return said[0]

    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(cli, "pctl", pctl))
        self.out = self.t / "at home" / "secrets.production.env.age"

    def test_it_asks_and_the_server_can_open_what_it_wrote(self):
        r, words = self.encrypt("STRIPE_KEY", "MAIL_TOKEN", "--scope", "till/production", "--out", str(self.out), answers=["sk_1", " two words "])
        self.assertEqual(pctl.decrypt_secrets(self.ctx, self.out.read_bytes(), "till/production"), {"STRIPE_KEY": "sk_1", "MAIL_TOKEN": " two words "})
        self.assertEqual(r["keys"], 2)
        for said in ("2 secrets of till/production", "apps/till/secrets.production.env.age", 'secrets = "secrets.production.env.age"', "commit signed"):
            self.assertIn(said, words)
        self.assertNotIn("sk_1", words + str(r))

    def test_the_account_behind_sudo_can_take_the_file_away(self):
        self.addCleanup(os.umask, os.umask(0o077))                         # pctl's own
        self.encrypt("K", "--scope", "till/production", "--out", str(self.out), answers=["v"])
        self.assertEqual((self.out.stat().st_mode & 0o777, self.out.parent.stat().st_mode & 0o777), (0o644, 0o755))
        se.change(pctl, self.ctx, "shop", "production", {"STRIPE_SECRET_KEY": "sk_new"}, [], "root", self.out.parent / "set")
        self.assertEqual({f.name: f.stat().st_mode & 0o777 for f in (self.out.parent / "set").iterdir()}, {"secrets.production.env.age": 0o644})
        self.assertEqual(os.umask(0o077), 0o077)                           # and it stays

    def test_lines_from_a_pipe_as_before(self):
        self.encrypt("--scope", "till/production", "--out", str(self.out), stdin=b"# a note\nA=1\n", tty=False)
        self.assertEqual(pctl.decrypt_secrets(self.ctx, self.out.read_bytes(), "till/production"), {"A": "1"})

    def test_what_it_refuses_leaves_no_file(self):
        for words, tty, answers, why in ((("A",), True, [""], "A: empty"), (("a",), True, ["x"], "not a secret's name"), ((), True, [], "KEY ... --scope"),
                                         (("PAAS_SCOPE",), True, ["x"], "not a secret's name"), (("A",), True, [PEM], "one line of text")):
            with self.assertRaisesRegex(pctl.PctlError, why, msg=words):
                self.encrypt(*words, "--scope", "till/production", "--out", str(self.out), tty=tty, answers=answers)
        with self.assertRaisesRegex(pctl.PctlError, "does not match"):
            self.encrypt("--scope", "till/production", "--out", str(self.out), stdin=b"PAAS_SCOPE=till/staging\nA=1\n", tty=False)
        self.assertFalse(self.out.exists())


class Asked(unittest.TestCase):
    def ask(self, keys, data=b"", tty=False):
        with mock.patch.object(sys, "stdin", Piped(data, tty)):
            return se.ask(pctl, "shop", "production", keys)

    def test_a_terminal_is_asked_for_each_and_shows_none(self):
        asked = []
        with mock.patch("getpass.getpass", lambda prompt, stream=None: asked.append(prompt) or f"v{len(asked)}"):
            self.assertEqual(self.ask(["A", "B"], tty=True), {"A": "v1", "B": "v2"})
        self.assertEqual(asked[0], "A for shop/production (not shown): ")

    def test_a_pipe_brings_one_value_or_lines(self):
        self.assertEqual(self.ask(["A"], b" spaces and a = stay \n"), {"A": " spaces and a = stay "})
        self.assertEqual(self.ask(["A"], b"x\r\n"), {"A": "x"})
        self.assertEqual(self.ask([], b"PAAS_SCOPE=shop/production\nA=1\nB=\"two words\"\n"), {"A": "1", "B": "two words"})
        for keys, data, why in ((["A", "B"], b"x", "the value of one KEY"), (["A", "A"], b"x", "twice"), ([], b"", "no KEY=VALUE line"),
                                ([], b"PAAS_SCOPE=shop/staging\nA=1\n", "another environment's"), (["A"], b"\xff\xfe", "base64"),
                                (["A"], b"x" * (se.MAX_INPUT + 1), "too much")):
            with self.assertRaises(pctl.PctlError) as e:
                self.ask(keys, data)
            self.assertIn(why, f"{e.exception} {e.exception.hint}")


class ReadsBack(unittest.TestCase):
    """What the app gets is what was given, in every way a secrets file comes to be."""
    ODD = {"A": '"both"', "B": "'both'", "C": " spaces ", "D": "a=b#c $x `y` \\", "E": '"', "F": "پسورد", "G": "'", "H": '""'}

    def test_a_value_with_quotes_or_spaces_at_its_ends(self):
        self.assertEqual(pctl.parse_dotenv(appsecrets.dotenv(pctl, "shop/production", self.ODD)), {"PAAS_SCOPE": "shop/production", **self.ODD})
        for bad in ("two\nlines", "end\n", "nul\x1csplit", "form\x0cfeed"):
            with self.assertRaisesRegex(pctl.PctlError, "K: a secret is one line"):
                appsecrets.dotenv(pctl, "shop/production", {"K": bad})

    def test_a_launch_and_an_import_write_it_so(self):
        """Until 0.27 both wrote KEY=VALUE as it was: a password that began and ended with a quote reached the app without them."""
        import composeimport
        given = []

        def age(args, input=None, **k):
            given.append(pctl.parse_dotenv(input))
            return types.SimpleNamespace(returncode=0, stdout=b"sealed")
        ctx = types.SimpleNamespace(repo=Path("/nonexistent"))
        with mock.patch("subprocess.run", age), mock.patch.object(pctl, "read_text", lambda *a: "age1x"), \
                mock.patch.object(pctl, "native_age_recipients", lambda r: "classical"):
            self.assertEqual(composeimport.seal(pctl, ctx, "shop", "production", self.ODD), b"sealed")
        self.assertEqual(given, [{"PAAS_SCOPE": "shop/production", **self.ODD}])
        source = Path(onboarding.__file__).read_text()
        self.assertIn("data = appsecrets.dotenv(", source)
        self.assertNotIn("PAAS_SCOPE=", source)


if __name__ == "__main__":
    unittest.main()
