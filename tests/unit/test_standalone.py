"""Standalone setup (pctl/standalone.py): the plan from facts, the configuration edit, and the apply against a real
git repository in a temp directory. Docker is faked; the signed first commit needs ssh-keygen."""
import importlib.util
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import standalone as sa  # noqa: E402

TEMPLATE = (ROOT / "host" / "files" / "platform.production.toml").read_text()
AGE_RECIPIENT = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"   # age's own documentation example


class TestEditConf(unittest.TestCase):
    def test_template_gets_exactly_the_three_settings(self):
        out, changed = sa.edit_conf(TEMPLATE, "/srv/git/state.git", "127.0.0.1:5000")
        self.assertEqual(sorted(changed), ["allowed_registries", "onboarding_local_commit", "repo_url"])
        new, old = tomllib.loads(out), tomllib.loads(TEMPLATE)
        self.assertEqual(new["platform"]["repo_url"], "/srv/git/state.git")
        self.assertIs(new["platform"]["onboarding_local_commit"], True)
        self.assertEqual(new["policy"]["allowed_registries"], ["127.0.0.1:5000/"])
        for sec in old:
            for k, v in old[sec].items():
                if k not in ("repo_url", "allowed_registries"):
                    self.assertEqual(new[sec][k], v, k)                        # signing, ports, limits: untouched
        self.assertIn("# pctl configuration template", out)                    # comments survive

    def test_second_run_changes_nothing(self):
        once, _ = sa.edit_conf(TEMPLATE, "/srv/git/state.git", "127.0.0.1:5000")
        twice, changed = sa.edit_conf(once, "/srv/git/state.git", "127.0.0.1:5000")
        self.assertEqual((twice, changed), (once, []))

    def test_an_owner_registry_list_is_extended_not_replaced(self):
        conf = TEMPLATE.replace('allowed_registries = ["ghcr.io/OWNER/"]', 'allowed_registries = ["ghcr.io/acme/"]')
        out, _ = sa.edit_conf(conf, "/srv/git/state.git", "127.0.0.1:5000")
        self.assertEqual(tomllib.loads(out)["policy"]["allowed_registries"], ["ghcr.io/acme/", "127.0.0.1:5000/"])

    def test_another_state_repository_is_refused(self):
        for url in ("git@github.com:acme/state.git", "/srv/other/state.git"):
            with self.assertRaises(sa.SetupError):
                sa.edit_conf(TEMPLATE.replace("git@github.com:OWNER/platform-state.git", url), "/srv/git/state.git", "127.0.0.1:5000")

    def test_missing_sections_and_keys_are_added(self):
        out, changed = sa.edit_conf('[platform]\ndomain = "example.org"\n', "/srv/git/state.git", "127.0.0.1:5000")
        conf = tomllib.loads(out)
        self.assertEqual((conf["platform"]["domain"], conf["platform"]["repo_url"]), ("example.org", "/srv/git/state.git"))
        self.assertEqual(conf["policy"]["allowed_registries"], ["127.0.0.1:5000/"])
        self.assertEqual(len(changed), 3)

    def test_keys_after_a_later_section_stay_in_their_section(self):
        conf = '[platform]\ndomain = "example.org"\n\n[policy]\nmax_memory = "1g"\n\n[platform.watch_plans]\n"a.example.org" = "x"\n'
        out, _ = sa.edit_conf(conf, "/srv/git/state.git", "127.0.0.1:5000")
        new = tomllib.loads(out)
        self.assertEqual(new["platform"]["watch_plans"], {"a.example.org": "x"})
        self.assertEqual(new["policy"]["max_memory"], "1g")
        self.assertEqual(new["platform"]["repo_url"], "/srv/git/state.git")

    def test_broken_toml_is_refused(self):
        with self.assertRaises(sa.SetupError):
            sa.edit_conf("[platform\n", "/srv/git/state.git", "127.0.0.1:5000")


class Host:
    """A temp host: configuration, key directory, fake docker."""
    def __init__(self, test: unittest.TestCase, conf_text: str = TEMPLATE):
        self.d = Path(tempfile.mkdtemp()); test.addCleanup(shutil.rmtree, self.d)
        (self.d / "keys").mkdir(); (self.d / "run").mkdir(); (self.d / "home").mkdir()
        (self.d / "keys" / "host.recipient").write_text(AGE_RECIPIENT + "\n")
        self.conf = self.d / "platform.toml"
        self.conf.write_text(conf_text.replace("[platform]", f'[platform]\nstate_dir = "{self.d}/state"\nrun_dir = "{self.d}/run"\n'
                                               f'age_identity = "{self.d}/keys/host.agekey"', 1)
                             .replace('allowed_signers = "/etc/paas/allowed_signers"', f'allowed_signers = "{self.d}/allowed_signers"'))
        self.repo, self.key = self.d / "git" / "state.git", self.d / "keys" / "state-signing"
        self.containers: dict[str, bool] = {}
        self.docker_calls: list[list[str]] = []
        real = pctl.run

        def run(cmd, **kw):
            if cmd[0] != "docker":
                return real(cmd, **kw)
            self.docker_calls.append(cmd)
            if cmd[1] == "inspect":
                name = cmd[-1]
                return subprocess.CompletedProcess(cmd, 0 if name in self.containers else 1,
                                                   "true\n" if self.containers.get(name) else "false\n", "")
            if cmd[1] == "ps":
                return subprocess.CompletedProcess(cmd, 0, "".join(f"{n}\n" for n, up in self.containers.items() if up and n != sa.REGISTRY_NAME), "")
            if cmd[1] == "run":
                self.containers[cmd[cmd.index("--name") + 1]] = True
            if cmd[1] == "start":
                self.containers[cmd[-1]] = True
            return subprocess.CompletedProcess(cmd, 0, "", "")
        pctl.run = run; test.addCleanup(setattr, pctl, "run", real)
        search = pctl.KEY_SEARCH
        pctl.KEY_SEARCH = (str(self.d / "keys"),); test.addCleanup(setattr, pctl, "KEY_SEARCH", search)
        facts = pctl.signer_key_facts                       # a root shell's view: scan the key directories
        test.addCleanup(setattr, pctl, "signer_key_facts", facts)

    def ctx(self):
        return pctl.Ctx(self.conf)

    def plan(self):
        return sa.plan(pctl, self.ctx(), self.conf, self.repo, self.key)

    def apply(self):
        return sa.apply(pctl, self.ctx(), self.conf, self.repo, self.key)


class TestPlan(unittest.TestCase):
    def test_fresh_install_needs_all_four_and_says_the_tradeoff(self):
        p = Host(self).plan()
        self.assertTrue(p["applicable"])
        self.assertEqual([(s["id"], s["done"]) for s in p["steps"]],
                         [("signer", False), ("repo", False), ("registry", False), ("conf", False)])
        self.assertIn("root here can sign desired state", p["tradeoff"])
        self.assertIn("pctl setup --apply", sa.human(p))

    def test_a_remote_repository_is_left_alone(self):
        h = Host(self, TEMPLATE.replace("git@github.com:OWNER/platform-state.git", "git@github.com:acme/state.git"))
        p = h.plan()
        self.assertFalse(p["applicable"])
        self.assertIn("remote state repository", p["reason"])
        with self.assertRaises(sa.SetupError):
            h.apply()
        self.assertFalse(h.key.exists()); self.assertFalse(h.repo.exists())
        self.assertFalse(any(c[1] in ("run", "start") for c in h.docker_calls))

    def test_an_existing_registry_under_another_name_is_reused(self):
        h = Host(self); h.containers["poc-registry"] = True
        reg = next(s for s in h.plan()["steps"] if s["id"] == "registry")
        self.assertTrue(reg["done"]); self.assertIn("poc-registry", reg["detail"])

    def test_the_plan_changes_nothing(self):
        h = Host(self); before = h.conf.read_text()
        h.plan()
        self.assertEqual(h.conf.read_text(), before)
        self.assertFalse(h.key.exists()); self.assertFalse(h.repo.exists())
        self.assertFalse(any(c[1] in ("run", "start") for c in h.docker_calls))


@unittest.skipUnless(shutil.which("ssh-keygen") and shutil.which("git"), "needs ssh-keygen and git")
class RegistryNamedLikeItsVolume(unittest.TestCase):
    """0.24 (R11-29): `docker inspect paas-registry` answers for any object of that name, the registry's volume
    included. With the volume there and no container (a standby that never ran setup, its volume shipped and put in
    place by the promotion; a server whose registry container was removed), 0.23 took the volume for the container,
    ran `docker start paas-registry`, failed, and every promotion stopped at its registry step, again on each rerun
    (measured with tests/realistic/standby_e2e.py: "promotion stopped at registry ... No such container")."""

    def test_a_volume_of_that_name_is_not_taken_for_the_container(self):
        import json
        import types
        from unittest import mock
        calls = []

        def run(cmd, check=True, **kw):
            calls.append(list(cmd))
            if cmd[:2] == ["docker", "inspect"]:
                if "--type" in cmd and cmd[cmd.index("--type") + 1] == "container":
                    return subprocess.CompletedProcess(cmd, 1, "[]\n", "Error: No such container: paas-registry")
                return subprocess.CompletedProcess(cmd, 0, json.dumps([{"Name": "paas-registry", "Driver": "local",
                                                                        "Mountpoint": "/var/lib/docker/volumes/paas-registry/_data"}]), "")
            if cmd[:2] == ["docker", "start"]:
                raise pctl.PctlError("command failed (1): docker start paas-registry...: No such container: paas-registry")
            return subprocess.CompletedProcess(cmd, 0, "cid\n", "")
        fake = types.SimpleNamespace(run=run, PctlError=pctl.PctlError)
        import regfence
        with mock.patch.object(regfence, "apply", lambda *a, **k: None):
            sa._start_registry(fake)
        runs = [c for c in calls if c[:3] == ["docker", "run", "-d"]]
        self.assertEqual(len(runs), 1, calls)
        self.assertIn("paas-registry:/var/lib/registry", runs[0])      # on the volume that is there
        self.assertFalse([c for c in calls if c[:2] == ["docker", "start"]])


class TestApply(unittest.TestCase):
    def test_apply_then_everything_is_in_place_and_verifiable(self):
        h = Host(self)
        r = h.apply()
        self.assertEqual(r["applied"], ["signer", "repo", "registry", "conf"])
        self.assertEqual(r["todo"], 0, r)
        self.assertEqual(oct(h.key.stat().st_mode & 0o777), "0o400")
        ctx = h.ctx()
        go = pctl.gitops_status(ctx)
        self.assertEqual(go["repo"]["kind"], "local path")
        self.assertEqual([s["principal"] for s in go["signers"] if s["private_key_on_host"]], [sa.PRINCIPAL])
        # the first commit is signed by the listed key and carries the host recipient
        v = pctl.git(ctx, "--git-dir", str(h.repo), "-c", "gpg.format=ssh", "-c", f"gpg.ssh.allowedSignersFile={h.d}/allowed_signers",
                     "verify-commit", "main", check=False)                     # the platform's own scrubbed git environment
        self.assertEqual(v.returncode, 0, v.stderr)
        self.assertIn(sa.PRINCIPAL, v.stderr)
        show = subprocess.run(["git", "--git-dir", str(h.repo), "show", "main:keys/recipients.txt"], capture_output=True, text=True)
        self.assertEqual(show.stdout.strip(), AGE_RECIPIENT)
        run = next(c for c in h.docker_calls if c[1] == "run")
        self.assertIn("127.0.0.1:5000:5000", run); self.assertIn("@sha256:", run[-1])      # loopback only, pinned

    def test_second_apply_is_a_no_op(self):
        h = Host(self); h.apply()
        head = subprocess.run(["git", "--git-dir", str(h.repo), "rev-parse", "main"], capture_output=True, text=True).stdout
        conf, signers = h.conf.read_text(), (h.d / "allowed_signers").read_text()
        r = h.apply()
        self.assertEqual(r["applied"], [])
        self.assertEqual(subprocess.run(["git", "--git-dir", str(h.repo), "rev-parse", "main"], capture_output=True, text=True).stdout, head)
        self.assertEqual((h.conf.read_text(), (h.d / "allowed_signers").read_text()), (conf, signers))

    def test_an_interrupted_run_continues(self):
        h = Host(self)
        sa._make_signer(pctl, h.ctx(), h.key)               # stopped after the first step
        r = h.apply()
        self.assertEqual(r["applied"], ["repo", "registry", "conf"]); self.assertEqual(r["todo"], 0)
        self.assertEqual((h.d / "allowed_signers").read_text().count(sa.PRINCIPAL), 1)

    def test_move_signer_from_an_older_key_on_the_host(self):
        """A host set up before `pctl setup` signs with a key elsewhere (a test signer). --move-signer creates the
        standard key, records the move in one commit signed by it, and stops trusting the old key; nothing else."""
        h = Host(self)
        old = h.d / "keys" / "poc" / "signing"; old.parent.mkdir()
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "platform-ci", "-f", str(old)], check=True)
        blob = (old.parent / "signing.pub").read_text().split()[1]
        (h.d / "allowed_signers").write_text(f'platform-ci namespaces="git" ssh-ed25519 {blob}\n')
        sa._make_repo(pctl, h.ctx(), h.repo, old)                 # history signed by the old key
        before = h.plan()
        sig = next(s for s in before["steps"] if s["id"] == "signer")
        self.assertFalse(sig["done"]); self.assertIn("move signing from platform-ci", sig["detail"])
        r = sa.apply(pctl, h.ctx(), h.conf, h.repo, h.key, only="signer")
        self.assertEqual(r["applied"], ["signer"])
        self.assertTrue(next(s for s in r["steps"] if s["id"] == "signer")["done"])
        self.assertFalse(any(c[1] in ("run", "start") for c in h.docker_calls))      # the registry step was not run
        self.assertNotIn("onboarding_local_commit = true", h.conf.read_text())       # nor the configuration step
        signers = (h.d / "allowed_signers").read_text()
        self.assertNotIn(blob, signers); self.assertIn(sa.PRINCIPAL, signers)
        self.assertIn(blob, (h.d / "allowed_signers.before-move").read_text())
        ctx = h.ctx()
        log = subprocess.run(["git", "--git-dir", str(h.repo), "log", "--format=%s", "main"], capture_output=True, text=True).stdout
        self.assertIn("no longer trusted", log.splitlines()[0]); self.assertEqual(len(log.splitlines()), 2)
        v = pctl.git(ctx, "--git-dir", str(h.repo), "-c", "gpg.format=ssh", "-c", f"gpg.ssh.allowedSignersFile={h.d}/allowed_signers",
                     "verify-commit", "main", check=False)
        self.assertEqual(v.returncode, 0, v.stderr)
        self.assertTrue(old.exists())                              # the old private key is the owner's to delete
        go = pctl.gitops_status(ctx)
        self.assertEqual([s["principal"] for s in go["signers"]], [sa.PRINCIPAL])
        self.assertEqual(sa.apply(pctl, h.ctx(), h.conf, h.repo, h.key, only="signer")["applied"], [])   # second run: nothing


if __name__ == "__main__":
    unittest.main()
