"""A trial (pctl/trial.py, install.sh --trial): a server with no domain gets a name made of its address and a first app,
says so wherever somebody looks, and moves to a domain of its own in one signed commit (CMP-4)."""
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import attention  # noqa: E402
import recipes  # noqa: E402
import trial  # noqa: E402

SCRIPT = ROOT / "install.sh"
HERE, NAME, OWN = "203.0.113.7", "203-0-113-7.sslip.io", "shop.example"


def git(*a, cwd=None):
    subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True)


def dns(**names):
    def resolve(name, port, **kw):
        if name not in names:
            raise OSError("Name or service not known")
        return [(2, 1, 6, "", (names[name], port))]
    return resolve


class TheName(unittest.TestCase):
    def test_there_and_back(self):
        self.assertEqual(trial.name_for(HERE), NAME)
        self.assertEqual(trial.address_in(NAME), HERE)

    def test_no_other_domain_is_a_trial(self):
        for d in ("shop.example", "sslip.io", "app.203-0-113-7.sslip.io", "300-0-113-7.sslip.io", f"{NAME}\n", f"{NAME}.example", "", None,
                  "203-0-113-7.sslip.iox", "203-0-113-7xsslip.io"):
            self.assertIsNone(trial.address_in(d), d)


class ItsConfiguration(unittest.TestCase):
    TEXT = f'# mine\n[platform]\ndomain = "{NAME}"     # the trial\ninstance = "x"\n[policy]\nallowed_registries = ["a/"]\n'

    def test_only_the_domain_changes(self):
        out = trial.edit_conf(self.TEXT, NAME, OWN)
        self.assertEqual(out, self.TEXT.replace(NAME, OWN))
        self.assertEqual(tomllib.loads(out)["platform"]["domain"], OWN)

    def test_a_file_it_cannot_edit_safely_is_refused(self):
        for t in (self.TEXT.replace(f'"{NAME}"', f"'{NAME}'"), self.TEXT + f'[other]\ndomain = "{NAME}"\n', self.TEXT.replace("domain", "x")):
            with self.assertRaisesRegex(trial.TrialError, "by hand"):
                trial.edit_conf(t, NAME, OWN)


class OnTheServer(unittest.TestCase):
    """The whole way on a standalone layout: a bare state repository, its clone as the applied tree, this host's signer."""

    def setUp(self):
        if not shutil.which("ssh-keygen"):
            self.skipTest("needs ssh-keygen")
        self.t = t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, t, True)
        self.origin, seed = t / "state.git", t / "seed"
        git("init", "-q", "--bare", "-b", "main", str(self.origin))
        git("clone", "-q", str(self.origin), str(seed))
        (seed / "README.md").write_text("desired state\n")
        git("add", ".", cwd=seed)
        git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "seed", cwd=seed)
        git("push", "-q", "origin", "HEAD:main", cwd=seed)
        key = t / "signer"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "host", "-f", str(key)], check=True)
        self.conf = t / "platform.toml"
        self.conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\ndomain = "{NAME}"\n'
                             f'repo_url = "{self.origin}"\nrepo_dir = "{t}/repo"\nrepo_branch = "main"\nmemory_budget = "1g"\n')
        self.ctx = pctl.Ctx(self.conf)
        self.ctx.run.mkdir(parents=True, exist_ok=True)
        git("clone", "-q", str(self.origin), str(self.ctx.repo))
        self.runs, self.events = [], []
        self.ctx.event = lambda name, **kw: self.events.append((name, kw))
        real = pctl.run

        def run(cmd, **k):
            if cmd[0] == "git":
                return real(cmd, **k)
            self.runs.append(cmd)
            out = {"create": "c0ffee\n", "image": json.dumps(["127.0.0.1:5000/catalog/welcome@sha256:" + "b" * 64])}.get(cmd[1], "")
            if cmd[:2] == ["docker", "cp"]:
                self.put[cmd[4].partition(":")[2]] = (Path(cmd[3]).read_text(), Path(cmd[3]).stat().st_mode & 0o777)
            if cmd[1] in self.fail:
                raise pctl.PctlError(f"{cmd[1]} failed")
            return subprocess.CompletedProcess(cmd, 0, out, "")
        self.put, self.fail = {}, set()
        for name, new in (("run", run), ("gitops_status", lambda ctx: {
                "repo": {"kind": "local path"}, "reconcile_paused": False,
                "signers": [{"principal": "host@test", "private_key_on_host": str(key), "signing_key": str(key)}]})):
            patch = mock.patch.object(pctl, name, new)
            patch.start()
            self.addCleanup(patch.stop)

    def applied(self) -> Path:
        """What reconcile does with the branch before anything else."""
        git("pull", "-q", "origin", "main", cwd=self.ctx.repo)
        return self.ctx.repo

    def welcome(self) -> dict:
        r = trial.welcome(pctl, self.ctx, "root")
        self.applied()
        return r

    def test_the_first_app_is_an_app_like_any_other(self):
        r = self.welcome()
        self.assertEqual((r["host"], r["changed"]), (f"welcome.{NAME}", True))
        d = self.ctx.repo / "apps" / "welcome"
        paas = pctl.load_paas(self.ctx.repo, "welcome")
        self.assertEqual(paas["env"]["production"]["hosts"], [f"welcome.{NAME}"])
        compose = (d / "compose.yaml").read_text()
        self.assertIn("image: 127.0.0.1:5000/catalog/welcome@sha256:" + "b" * 64, compose)       # by digest, never by name
        self.assertIn("read_only: true", compose)
        self.assertNotIn("upstream", compose)                       # it was made here, and the file says so
        signed = subprocess.run(["git", "cat-file", "commit", "HEAD"], cwd=self.ctx.repo, capture_output=True, text=True).stdout
        self.assertIn("BEGIN SSH SIGNATURE", signed)
        self.assertTrue(any(c[0] == "systemd-run" and c[-1] == "reconcile" for c in self.runs))
        self.runs.clear()
        self.assertFalse(self.welcome()["changed"])                 # again: nothing
        self.assertEqual(self.runs, [])

    def test_its_image_is_the_pinned_one_and_two_files(self):
        self.welcome()
        docker = [c[1] for c in self.runs if c[0] == "docker"]
        self.assertEqual(docker, ["create", "cp", "cp", "commit", "rm", "push", "image"])
        self.assertIn(recipes.IMAGES["caddy"], next(c for c in self.runs if c[1] == "create"))
        self.assertEqual({k: m for k, (_, m) in self.put.items()}, {"/srv/index.html": 0o644, "/etc/caddy/Caddyfile": 0o644})
        self.assertNotIn(NAME, self.put["/srv/index.html"][0])      # it stays right after the domain changed

    def test_the_container_it_was_made_in_does_not_stay(self):
        self.fail = {"commit"}
        with self.assertRaises(pctl.PctlError):
            trial.welcome(pctl, self.ctx, "root")
        self.assertIn(["docker", "rm", "-f", "c0ffee"], self.runs)

    def test_the_plan_names_what_changes_and_what_is_missing(self):
        self.welcome()
        pl = trial.plan(pctl, self.ctx, " Shop.Example. ", dns())
        self.assertEqual((pl["to"], pl["address"], pl["files"]), (OWN, HERE, {"apps/welcome/paas.toml": [f"welcome.{NAME}"]}))
        self.assertEqual(pl["dns"], [{"name": f"welcome.{OWN}", "problem": "has no address yet"}])
        self.assertFalse(pl["ready"])
        self.assertIn(f"set an A record to {HERE}", trial.human(pl))
        pl = trial.plan(pctl, self.ctx, OWN, dns(**{f"welcome.{OWN}": "198.51.100.9"}))
        self.assertEqual(pl["dns"][0]["problem"], "points at 198.51.100.9")
        pl = trial.plan(pctl, self.ctx, OWN, dns(**{f"welcome.{OWN}": HERE}))
        self.assertTrue(pl["ready"])
        self.assertIn("--apply", trial.human(pl))
        self.assertIn(NAME, self.conf.read_text())                  # a plan changes nothing

    def test_a_domain_of_its_own_in_one_go(self):
        self.welcome()
        before = self.conf.read_text()
        with self.assertRaisesRegex(trial.TrialError, "has no address yet"):
            trial.move(pctl, self.ctx, self.conf, OWN, "root", resolve=dns())
        self.assertEqual(self.conf.read_text(), before)
        r = trial.move(pctl, self.ctx, self.conf, OWN, "root", resolve=dns(**{f"welcome.{OWN}": HERE}))
        self.assertEqual(self.conf.read_text(), before.replace(NAME, OWN))
        self.assertEqual(self.ctx.p["domain"], OWN)
        self.assertEqual(pctl.load_paas(self.applied(), "welcome")["env"]["production"]["hosts"], [f"welcome.{OWN}"])
        self.assertEqual(self.events[-1], ("trial.ended", {"domain": OWN, "files": 1, "by": "root"}))
        self.assertIn(r["commit"][:12], trial.human(r))
        with self.assertRaisesRegex(trial.TrialError, "not on trial"):
            trial.plan(pctl, self.ctx, "other.example")

    def test_behind_a_tunnel_it_goes_ahead_when_told(self):
        self.welcome()
        trial.move(pctl, self.ctx, self.conf, OWN, "root", anyway=True, resolve=dns())
        self.assertIn(OWN, self.conf.read_text())

    def test_without_the_commit_the_setting_goes_back(self):
        """Half of it would be a platform that refuses every host its apps have."""
        self.welcome()
        before = self.conf.read_text()
        other = self.t / "other"                                    # somebody pushed since: this server has not applied it yet
        git("clone", "-q", str(self.origin), str(other))
        with (other / "apps" / "welcome" / "paas.toml").open("a") as f:
            f.write("# newer\n")
        git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "newer", cwd=other)
        git("push", "-q", "origin", "HEAD:main", cwd=other)
        import appsettings
        with self.assertRaisesRegex(appsettings.SettingsError, "newer apps/welcome/paas.toml"):
            trial.move(pctl, self.ctx, self.conf, OWN, "root", anyway=True, resolve=dns())
        self.assertEqual(self.conf.read_text(), before)
        self.assertEqual([e for e, _ in self.events if e == "trial.ended"], [])

    def test_cut_off_between_the_two_the_same_command_does_the_rest(self):
        self.welcome()
        real = pctl.write_atomic
        with mock.patch.object(pctl, "write_atomic", lambda f, *a, **k: real(f, *a, **k) if Path(f) != self.conf else 1 / 0), \
                self.assertRaises(ZeroDivisionError):
            trial.move(pctl, self.ctx, self.conf, OWN, "root", anyway=True, resolve=dns())
        self.assertEqual(self.ctx.p["domain"], NAME)
        self.ctx.repo = self.applied()                              # reconcile has the commit, and refuses its names so far
        r = trial.move(pctl, self.ctx, self.conf, OWN, "root", anyway=True, resolve=dns())
        self.assertEqual((r["files"], self.ctx.p["domain"], "commit" in r), ({}, OWN, False))
        self.assertIn(f'domain = "{OWN}"', self.conf.read_text())

    def test_a_name_that_is_no_domain_of_ones_own(self):
        for bad in ("shop", "https://shop.example", trial.name_for("198.51.100.1"), "a b.example", ""):
            with self.assertRaisesRegex(trial.TrialError, "not a domain of your own"):
                trial.plan(pctl, self.ctx, bad, dns())

    def test_the_doctor_and_the_guide_say_it_until_then(self):
        import guide
        found = [f for f in attention.findings(pctl, self.ctx) if f["subject"] == "trial"]
        self.assertEqual([f["severity"] for f in found], ["low"])
        self.assertIn("pctl setup --domain", json.dumps(found[0]["actions"]))
        self.assertIn("domain", [s["id"] for s in guide.steps(pctl, self.ctx, self.conf)["steps"]])
        self.ctx.p["domain"] = OWN
        self.assertEqual([f for f in attention.findings(pctl, self.ctx) if f["subject"] == "trial"], [])
        self.assertNotIn("domain", [s["id"] for s in guide.steps(pctl, self.ctx, self.conf)["steps"]])


class TheInstaller(unittest.TestCase):
    def run_(self, *args):
        return subprocess.run(["bash", str(SCRIPT), "--print-config", *args], capture_output=True, text=True)

    def test_the_domain_is_the_address(self):
        r = self.run_("--trial", "--address", HERE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(tomllib.loads(r.stdout)["platform"]["domain"], NAME)

    def test_what_does_not_go_together(self):
        for args, why in ((("--trial", "--domain", "shop.example"), "leave --domain out"), (("--address", HERE), "goes with --trial"),
                          (("--trial", "--address", "here"), "not an IPv4 address"), (("--trial", "--address", "::1"), "not an IPv4 address")):
            r = self.run_(*args)
            self.assertNotEqual(r.returncode, 0, args)
            self.assertIn(why, r.stderr)

    def test_a_server_that_has_a_domain_is_left_alone(self):
        """Its own check, run on a configuration: a server with another domain is refused and named, a new one and a trial that is tried again go on. It
        stands in front of the first change, and so of the first question to the network."""
        text = SCRIPT.read_text()
        i = text.index("if ((TRIAL)) && [[ $MODE == install ]]; then\n"); check = text[i:text.index("\n  fi\n", i) + 6] + "fi"
        self.assertLess(i, text.index("# ---------------------------------------------------- firewall prerequisites"))
        with tempfile.TemporaryDirectory() as t:
            conf = Path(t) / "platform.toml"
            for there, stays in ((None, False), (NAME, False), (OWN, True)):
                if there:
                    conf.write_text(f'[platform]\ndomain = "{there}"\n')
                r = subprocess.run(["bash", "-c", f'die() {{ echo "die: $*"; exit 3; }}\n{check}\necho "goes on"'], capture_output=True, text=True, timeout=20,
                                   env={"PATH": "/usr/bin:/bin", "TRIAL": "1", "MODE": "install", "CONF": str(conf), "DOMAIN": NAME, "HERE": t, "ADDRESS": HERE})
                self.assertEqual((r.returncode, "goes on" in r.stdout), (3, False) if stays else (0, True), (there, r.stdout, r.stderr))
            self.assertIn(OWN, r.stdout)


if __name__ == "__main__":
    unittest.main()
