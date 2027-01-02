"""Cloning an app environment: a new [env.<to>] copied from another, with its own host names (private by default),
secrets and data only when asked, committed signed like a settings change (docs/environments.md)."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import releasespec  # noqa: E402
import pctl  # noqa: E402
import envclone as ec  # noqa: E402
import knownkeys  # noqa: E402
import services as svc  # noqa: E402

PAAS = """name = "shop"
route_service = "web"
port = 8080
health_path = "/healthz"

[defaults]
memory = "128m"

[env.production]
hosts = ["shop.example.net"]   # the public name
memory = "256m"
secrets = "secrets.production.env.age"
replicas = 2

[env.production.variables]
APP_ENV = "production"

[env.production.bindings.DATABASE_URL]
service = "main"
kind = "postgres"

# previews
[env.preview]
memory = "96m"

[bindings.CACHE_URL]
service = "cache"
"""
COMPOSE = "services:\n  web:\n    image: 127.0.0.1:5000/shop@sha256:" + "a" * 64 + "\n"


def git(*a, cwd=None):
    return subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True,
                          env={**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}).stdout


class CloneText(unittest.TestCase):
    def test_the_environment_and_its_tables_are_copied_and_nothing_else_changes(self):
        out = ec.clone_text(PAAS, "production", "staging", ["shop-staging.example.net"], True, "none", False)
        self.assertTrue(out.startswith(PAAS.rstrip("\n")))                  # the old file, byte for byte, first
        d = tomllib.loads(out)
        st = d["env"]["staging"]
        self.assertEqual(st["hosts"], ["shop-staging.example.net"])
        self.assertIs(st["private"], True)
        self.assertNotIn("secrets", st)
        self.assertNotIn("seed", st)
        self.assertEqual(st["replicas"], 2)
        self.assertEqual(st["variables"], {"APP_ENV": "production"})
        self.assertEqual(st["bindings"]["DATABASE_URL"], {"service": "main", "kind": "postgres"})
        self.assertEqual(d["env"]["production"], tomllib.loads(PAAS)["env"]["production"])
        self.assertNotIn("# previews", out[len(PAAS):])                      # the next table's comment stays there

    def test_a_variable_goes_along_only_with_its_secret(self):
        """secrets_env that names a secret the clone's file does not have stops every deploy of the clone."""
        given = 'secrets_env = { STRIPE_KEY = "STRIPE_SECRET_KEY", DB = "DATABASE_URL" }'
        text = PAAS.replace('secrets = "secrets.production.env.age"\n', f'secrets = "secrets.production.env.age"\n{given}\n')
        clone = lambda *a, **k: tomllib.loads(ec.clone_text(text, "production", "qa", [], True, *a, **k))["env"]                    # noqa: E731
        self.assertNotIn("secrets_env", clone("none", False)["qa"])
        self.assertEqual(clone("copy", False)["qa"]["secrets_env"], {"STRIPE_KEY": "STRIPE_SECRET_KEY", "DB": "DATABASE_URL"})
        some = clone("copy", False, keys=["DATABASE_URL", "NOTE"])
        self.assertEqual(some["qa"]["secrets_env"], {"DB": "DATABASE_URL"})
        self.assertEqual(len(some["production"]["secrets_env"]), 2, "the source changed")
        self.assertNotIn("secrets_env", clone("copy", False, keys=["NOTE"])["qa"])

    def test_nor_does_one_of_the_defaults(self):
        """An imported app has secrets_env in [defaults]: without a word about it the clone got those of [defaults], and every deploy of it stopped."""
        for given in ('secrets_env = { STRIPE_KEY = "STRIPE_SECRET_KEY", DB = "DATABASE_URL" }', 'secrets_env.STRIPE_KEY = "STRIPE_SECRET_KEY"\nsecrets_env.DB = "DATABASE_URL"'):
            text = PAAS.replace('[defaults]\n', f'[defaults]\n{given}\n')
            clone = lambda *a, **k: tomllib.loads(ec.clone_text(text, "production", "qa", [], True, *a, **k))["env"]["qa"]      # noqa: B023, E731
            self.assertEqual(clone("none", False)["secrets_env"], {})
            self.assertNotIn("secrets_env", clone("copy", False), "all of them are there: as [defaults] says")
            self.assertEqual(clone("copy", False, keys=["DATABASE_URL"])["secrets_env"], {"DB": "DATABASE_URL"})
            self.assertEqual(clone("copy", False, keys=["NOTE"])["secrets_env"], {})

    def test_one_for_a_single_service_stays_so(self):
        for given in ('secrets_env = { "web.KEY" = "A", DB = "B" }', 'secrets_env.web.KEY = "A"\nsecrets_env.DB = "B"'):
            text = PAAS.replace('replicas = 2\n', f'replicas = 2\n{given}\n')
            clone = lambda *a, **k: tomllib.loads(ec.clone_text(text, "production", "qa", [], True, *a, **k))["env"]["qa"]      # noqa: B023, E731
            self.assertEqual(knownkeys.variables_of(clone("copy", False)["secrets_env"]), {"web.KEY": "A", "DB": "B"})
            if "{" in given:
                self.assertEqual(clone("copy", False, keys=["A"])["secrets_env"], {"web.KEY": "A"})
            else:                                             # one line for each: refused, never guessed
                with self.assertRaisesRegex(ec.CloneError, "in the state repository"):
                    clone("copy", False, keys=["A"])

    def test_secrets_and_data_only_when_asked(self):
        d = tomllib.loads(ec.clone_text(PAAS, "production", "qa", [], False, "copy", True))
        self.assertEqual(d["env"]["qa"]["secrets"], "secrets.qa.env.age")
        self.assertEqual(d["env"]["qa"]["seed"], "production")
        self.assertNotIn("private", d["env"]["qa"])
        self.assertEqual(d["env"]["qa"]["hosts"], [])

    def test_refusals(self):
        with self.assertRaisesRegex(ec.CloneError, "already exists"):
            ec.clone_text(PAAS, "production", "production", [], True, "none", False)
        with self.assertRaisesRegex(ec.CloneError, "no environment"):
            ec.clone_text(PAAS, "nope", "qa", [], True, "none", False)
        with self.assertRaisesRegex(ec.CloneError, "no environment"):
            ec.clone_text(PAAS, "preview", "qa", [], True, "none", False)
        inline = PAAS.replace('[env.preview]\nmemory = "96m"', 'env.preview = { memory = "96m" }').replace(
            "[env.production]", "[env]\nproduction.memory = \"1g\"\n[env.production2]")
        with self.assertRaises(ec.CloneError):
            ec.clone_text(inline, "production", "qa", [], True, "none", False)


class Seed(unittest.TestCase):
    def test_seed_names_another_environment_of_the_app(self):
        paas = tomllib.loads(PAAS)
        paas["env"]["staging"] = {}
        self.assertEqual(releasespec.seed_source(pctl, paas, {"seed": "production"}, "staging", False), ("production", []))
        for bad in ("staging", "nope", "preview", "Prod", 3):
            self.assertTrue(releasespec.seed_source(pctl, paas, {"seed": bad}, "staging", False)[1], bad)
        self.assertTrue(releasespec.seed_source(pctl, paas, {"seed": "production"}, "pr-1", True)[1])
        envc = {"seed": "production", "memory": "1g"}
        releasespec.seed_source(pctl, paas, envc, "staging", False)
        self.assertNotIn("seed", envc)                       # taken out: the release id moves only through meta
        self.assertEqual(releasespec.seed_source(pctl, paas, {}, "staging", False), (None, []))

    def test_bindings_of_a_seeded_environment_start_from_the_same_database_of_the_source(self):
        raw = {"DATABASE_URL": {"service": "main", "kind": "postgres"}, "CACHE_URL": {"service": "cache", "kind": "valkey"},
               "OTHER": {"service": "main", "database": "ledger"}}
        out, bad = svc.parse_bindings(raw, "shop", "staging", False, env_seed="production")
        self.assertEqual(bad, [])
        self.assertEqual(out["DATABASE_URL"]["seed"], "shop_production")
        self.assertEqual(out["DATABASE_URL"]["database"], "shop_staging")
        self.assertEqual(out["OTHER"]["seed"], "ledger_production")
        self.assertNotIn("seed", out["CACHE_URL"])
        plain, _ = svc.parse_bindings(raw, "shop", "staging", False)
        self.assertFalse(any("seed" in b for b in plain.values()))      # without seed: ids as before
        # a binding-level seed stays a preview feature
        _, bad = svc.parse_bindings({"D": {"service": "main", "kind": "postgres", "seed": "production"}}, "shop", "staging", False)
        self.assertTrue(bad)

    def test_seed_copy_fills_only_new_empty_databases(self):
        calls = []

        def fake_exec(p, s, sql, db="postgres", timeout=60):
            calls.append((db, sql))
            if "FROM pg_class" in sql:
                return "3"                                   # the target already holds tables
            return "1"
        saved = svc._exec
        svc._exec = fake_exec
        self.addCleanup(setattr, svc, "_exec", saved)
        with self.assertRaisesRegex(svc.ServiceError, "preview databases or databases created just now"):
            svc.seed_copy(None, {"name": "db", "container": "c"}, "shop_production", "shop_staging", "shop_staging")
        with self.assertRaisesRegex(svc.ServiceError, "already holds tables"):
            svc.seed_copy(None, {"name": "db", "container": "c"}, "shop_production", "shop_staging", "shop_staging", fresh=True)
        with self.assertRaisesRegex(svc.ServiceError, "into itself"):
            svc.seed_copy(None, {"name": "db", "container": "c"}, "shop_staging", "shop_staging", "shop_staging", fresh=True)

    def copied(self, dump, load):
        """seed_copy between two stand-ins for `docker exec`: the shell lines of pg_dump and of psql."""
        with tempfile.TemporaryDirectory() as t:
            docker = Path(t) / "docker"
            docker.write_text(f'#!/bin/sh\ncase "$*" in *" -i "*) {load};; *) {dump};; esac\n')
            docker.chmod(0o755)
            with mock.patch.object(svc, "_exec", side_effect=["0", "1", ""]) as self.su, mock.patch.dict(os.environ, {"PATH": f"{t}:/usr/bin:/bin"}):
                got = svc.seed_copy(pctl, {"name": "db", "container": "db"}, "shop_production", "shop_pr_7", "shop_pr_7")
            return got, (Path(t) / "docker.in").read_text()

    def test_a_copy_belongs_to_the_role_it_is_made_for(self):
        got, given = self.copied("printf 'SET x = 1;\\nCREATE SCHEMA app;\\nCREATE TABLE app.t ();\\n'", 'cat > "$0.in"')
        self.assertEqual(given, "SET x = 1;\nCREATE TABLE app.t ();\n" + svc.JOBS_OFF, "a session of the role's own, and no other's before it")
        self.assertEqual(self.su.call_args.args[2], 'SET x = 1;\nCREATE SCHEMA IF NOT EXISTS app AUTHORIZATION "shop_pr_7";\n', "the superuser makes the schema and nothing else")
        self.assertEqual(got["bytes"], len(given))

    def test_a_copy_that_fails_says_which_side_and_ends(self):
        """With psql stopped at an error nobody read pg_dump any more, and the copy waited half an hour for it."""
        t0 = time.monotonic()
        with self.assertRaisesRegex(svc.ServiceError, "copying shop_production into shop_pr_7 failed: .*rc=3: ERROR: no such type"):
            self.copied("yes 'INSERT INTO app.t VALUES (1);'", "head -c 100000 >/dev/null; echo 'ERROR: no such type' >&2; exit 3")
        with self.assertRaisesRegex(svc.ServiceError, "rc=1: pg_dump: error: the table is damaged"):
            self.copied("echo 'CREATE TABLE t ();'; echo 'pg_dump: error: the table is damaged' >&2; exit 1", "cat >/dev/null")
        self.assertLess(time.monotonic() - t0, 30)


class ProposeAndApply(unittest.TestCase):
    def setUp(self):
        if not shutil.which("ssh-keygen"):
            self.skipTest("needs ssh-keygen")
        self.t = t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, t, True)
        origin = t / "state.git"
        git("init", "-q", "--bare", "-b", "main", str(origin))
        seed = t / "seed"
        git("clone", "-q", str(origin), str(seed))
        a = seed / "apps" / "shop"
        a.mkdir(parents=True)
        (a / "paas.toml").write_text(PAAS)
        (a / "compose.yaml").write_text(COMPOSE)
        # a real sealed file for shop/production, to this server's key (resealing decrypts it, R7-6)
        self.agekey = t / "host.agekey"
        subprocess.run(["age-keygen", "-o", str(self.agekey)], check=True, capture_output=True)
        rcp = subprocess.run(["age-keygen", "-y", str(self.agekey)], check=True, capture_output=True, text=True).stdout.strip()
        (a / "secrets.production.env.age").write_bytes(subprocess.run(
            ["age", "-r", rcp], input=b"PAAS_SCOPE=shop/production\nDATABASE_URL=postgres://x\n"
                                     b"STRIPE_SECRET_KEY=sk_live_abcdefgh\nNOTE=\"quoted value\"\n",
            check=True, capture_output=True).stdout)
        git("add", ".", cwd=seed)
        git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "seed", cwd=seed)
        git("push", "-q", "origin", "HEAD:main", cwd=seed)
        self.key = t / "signer"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "host", "-f", str(self.key)], check=True)
        conf = t / "p.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\ndomain = "example.net"\n'
                        f'repo_url = "{origin}"\nrepo_dir = "{t}/repo"\nrepo_branch = "main"\nmemory_budget = "2g"\n'
                        'onboarding_local_commit = true\n[policy]\nallowed_registries = ["127.0.0.1:5000/"]\n')
        self.ctx = pctl.Ctx(conf)
        self.ctx.p["age_identity"] = str(self.agekey)
        self.ctx.run.mkdir(parents=True, exist_ok=True)
        git("clone", "-q", str(origin), str(self.ctx.repo))
        self.origin, self.runs, self.events = origin, [], []
        saved = {k: getattr(pctl, k) for k in ("gitops_status", "build_spec", "status", "run")}
        self.addCleanup(lambda: [setattr(pctl, k, v) for k, v in saved.items()])
        signers = [{"principal": "host@test", "private_key_on_host": str(self.key), "signing_key": str(self.key)}]
        pctl.gitops_status = lambda ctx: {"repo": {"kind": "local path"}, "signers": signers, "reconcile_paused": False}
        pctl.status = lambda ctx: {"host": {"memory_budget": 2 << 30, "committed_app_memory": 512 << 20}, "apps": []}
        real_run = saved["run"]
        pctl.run = lambda args, **k: self.runs.append(args) if args[0] == "systemd-run" else real_run(args, **k)
        self.ctx.event = lambda name, **kw: self.events.append((name, kw))
        self.specs = []

        def fake_spec(ctx, app, env, repo=None):
            paas = pctl.load_paas(repo, app)
            envc = pctl.env_config(ctx, paas, env)
            envc["_env"] = env
            seed, bad = releasespec.seed_source(pctl, paas, envc, env, False)
            if envc.get("secrets") and not (repo / "apps" / app / envc["secrets"]).is_file():
                raise pctl.PctlError(f"{app}/{env}: secrets file {envc['secrets']} missing")
            compose = {"services": {"web": {"image": "127.0.0.1:5000/shop@sha256:" + "a" * 64, "user": "1000:1000",
                                            "read_only": True, "healthcheck": {"test": ["CMD", "true"], "interval": "15s"}}}}
            self.specs.append((env, envc, seed))
            return {"release": "r", "compose": compose, "env_config": {**envc, "replicas": 1},
                    "meta": {"seed": seed} if seed else {}, "violations": pctl.check_policy(ctx, app, paas, envc, compose) + bad}
        pctl.build_spec = fake_spec

    def test_propose_defaults_private_with_a_name_under_the_platform_domain(self):
        pr = ec.propose(pctl, self.ctx, "shop", "production", "staging")
        self.assertTrue(pr["validation"]["ok"], pr["validation"])
        self.assertEqual(pr["hosts"], ["shop-staging.example.net"])
        self.assertTrue(pr["private"])
        self.assertEqual(pr["files"], ["apps/shop/paas.toml"])
        self.assertIn("+[env.staging]", pr["diff"])
        self.assertTrue(any("no secrets" in r["text"] for r in pr["risks"]))
        self.assertEqual(pr["mode"], "local-commit")
        self.assertTrue(pr["capacity"]["fits"])
        self.assertNotIn("_files", ec.public(pr))
        with self.assertRaisesRegex(ec.CloneError, "name must match"):
            ec.propose(pctl, self.ctx, "shop", "production", "Stag-ing")
        with self.assertRaisesRegex(ec.CloneError, "host names"):
            ec.propose(pctl, self.ctx, "shop", "production", "qa", hosts=["not a host"])
        bad = ec.propose(pctl, self.ctx, "shop", "production", "qa", hosts=["qa.elsewhere.org"])
        self.assertFalse(bad["validation"]["ok"])

    def test_an_address_of_the_source_is_named(self):
        """An app that is told its own address sends its visitors there: those of the clone to production (up to 0.26 without a word)."""
        said = [r["text"] for r in ec.propose(pctl, self.ctx, "shop", "production", "staging")["risks"]]
        self.assertFalse([t for t in said if "an address of production" in t], said)
        web = {"environment": {"APP_URL": "https://SHOP.example.net/x", "LIKE_IT": "https://myshop.example.net https://shop.example.network", "N": None}}
        spec = {"env_config": {"variables": {"HOME_PAGE": "shop.example.net"}}, "compose": {"services": {"web": web, "job": {"environment": ["CALLS=http://shop.example.net:80", "B"]}, "db": {}}}}
        self.assertEqual(ec._still_the_source(spec, ["shop.example.net"]), ["APP_URL", "CALLS", "HOME_PAGE"])
        self.assertEqual(ec._still_the_source(spec, []), [])
        spec["env_config"]["variables"]["APP_URL"] = "https://staging.example.net"             # its own, over the one in compose.yaml
        self.assertEqual(ec._still_the_source(spec, ["shop.example.net"]), ["CALLS", "HOME_PAGE"])
        p = self.ctx.repo / "apps/shop/paas.toml"
        p.write_text(p.read_text().replace('APP_ENV = "production"', 'APP_ENV = "production"\nAPP_URL = "https://' + tomllib.loads(PAAS)["env"]["production"]["hosts"][0] + '"'))
        said = [r["text"] for r in ec.propose(pctl, self.ctx, "shop", "production", "staging")["risks"]]
        self.assertTrue([t for t in said if t.startswith("APP_URL names an address of production") and "[env.staging.variables]" in t], said)

    def test_apply_commits_the_clone_with_its_secrets_and_seed_signed(self):
        pr = ec.propose(pctl, self.ctx, "shop", "production", "staging", secrets="copy", data=True)
        self.assertTrue(pr["validation"]["ok"], pr["validation"])
        self.assertEqual(pr["files"], ["apps/shop/paas.toml", "apps/shop/secrets.staging.env.age"])
        self.assertTrue(any("same accounts" in r["text"] for r in pr["risks"]))
        self.assertIn(("staging", "production"), [(e, s) for e, _, s in self.specs])
        r = ec.apply(pctl, self.ctx, "shop", "production", "staging", pr["base"], "admin", secrets="copy", data=True)
        check = self.t / "check"
        git("clone", "-q", str(self.origin), str(check))
        a = check / "apps" / "shop"
        d = tomllib.loads((a / "paas.toml").read_text())
        self.assertEqual(d["env"]["staging"]["seed"], "production")
        self.assertEqual(d["env"]["staging"]["secrets"], "secrets.staging.env.age")
        # resealed: a new ciphertext bound to shop/staging, the same values (0.19 copied the bytes, bound to production)
        self.assertNotEqual((a / "secrets.staging.env.age").read_bytes(), (a / "secrets.production.env.age").read_bytes())
        got = pctl.decrypt_secrets(self.ctx, (a / "secrets.staging.env.age").read_bytes(), "shop/staging")
        self.assertEqual(got, {"DATABASE_URL": "postgres://x", "STRIPE_SECRET_KEY": "sk_live_abcdefgh", "NOTE": "quoted value"})
        with self.assertRaisesRegex(pctl.PctlError, "scope mismatch"):      # and it opens for staging only
            pctl.decrypt_secrets(self.ctx, (a / "secrets.staging.env.age").read_bytes(), "shop/production")
        allowed = self.t / "allowed"
        allowed.write_text("host@test " + " ".join(self.key.with_suffix(".pub").read_text().split()[:2]) + "\n")
        v = subprocess.run(["git", "-c", "gpg.format=ssh", "-c", f"gpg.ssh.allowedSignersFile={allowed}", "verify-commit",
                            r["commit"]], cwd=check, capture_output=True, text=True,
                           env={**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"})
        self.assertEqual(v.returncode, 0, v.stderr)
        self.assertIn("shop/staging: clone of production with its data", git("log", "-1", "--format=%s", cwd=check))
        self.assertEqual(self.runs[-1][-1], "reconcile")
        self.assertEqual(self.events[-1][0], "env.cloned")
        with self.assertRaisesRegex(ec.CloneError, "already exists|changed since|newer"):
            ec.apply(pctl, self.ctx, "shop", "production", "staging", pr["base"], "admin")

    def test_a_copied_ciphertext_could_never_deploy(self):
        """Why 0.20 reseals: the scope line inside the file names the source environment (decrypt refuses it)."""
        ct = (self.ctx.repo / "apps" / "shop" / "secrets.production.env.age").read_bytes()
        with self.assertRaisesRegex(pctl.PctlError, "scope mismatch"):
            pctl.decrypt_secrets(self.ctx, ct, "shop/staging")

    def test_live_credentials_are_named_and_can_be_left_out(self):
        pr = ec.propose(pctl, self.ctx, "shop", "production", "staging", secrets="copy")
        high = [r["text"] for r in pr["risks"] if r["level"] == "high"]
        self.assertTrue(high and "STRIPE_SECRET_KEY" in high[0], pr["risks"])
        self.assertNotIn("sk_live_", json.dumps(ec.public(pr), default=str))          # names only, never values
        self.assertEqual(pr["secret_keys"], ["DATABASE_URL", "NOTE", "STRIPE_SECRET_KEY"])
        pr = ec.propose(pctl, self.ctx, "shop", "production", "staging", secrets="copy", drop=["STRIPE_SECRET_KEY"])
        self.assertEqual((pr["secret_keys"], pr["dropped_secrets"]), (["DATABASE_URL", "NOTE"], ["STRIPE_SECRET_KEY"]))
        self.assertIn("2 keys, sealed to", pr["risks"][0]["text"])
        self.assertFalse([r for r in pr["risks"] if r["level"] == "high"])
        got = pctl.decrypt_secrets(self.ctx, pr["_files"]["apps/shop/secrets.staging.env.age"], "shop/staging")
        self.assertNotIn("STRIPE_SECRET_KEY", got)
        with self.assertRaisesRegex(ec.CloneError, "does not have"):
            ec.propose(pctl, self.ctx, "shop", "production", "staging", secrets="copy", drop=["NOPE"])
        with self.assertRaisesRegex(ec.CloneError, "goes with --secrets copy"):
            ec.propose(pctl, self.ctx, "shop", "production", "staging", drop=["NOTE"])

    def test_a_source_file_with_another_scope_is_not_resealed(self):
        a = self.ctx.repo / "apps" / "shop"
        rcp = subprocess.run(["age-keygen", "-y", str(self.agekey)], check=True, capture_output=True, text=True).stdout.strip()
        (a / "secrets.production.env.age").write_bytes(subprocess.run(
            ["age", "-r", rcp], input=b"PAAS_SCOPE=blog/production\nK=v\n", check=True, capture_output=True).stdout)
        with self.assertRaisesRegex(ec.CloneError, "could not be opened"):
            ec.propose(pctl, self.ctx, "shop", "production", "staging", secrets="copy")

    def test_only_a_standalone_server_commits_itself(self):
        pctl.gitops_status = lambda ctx: {"repo": {"kind": "remote"}, "signers": [], "reconcile_paused": False}
        pr = ec.propose(pctl, self.ctx, "shop", "production", "qa")
        self.assertEqual(pr["mode"], "pull-request")
        with self.assertRaisesRegex(ec.CloneError, "does not sign"):
            ec.apply(pctl, self.ctx, "shop", "production", "qa", pr["base"], "admin")
        self.assertEqual(self.runs, [])


if __name__ == "__main__":
    unittest.main()
