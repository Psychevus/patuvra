"""The sudo door into root's pctl gives the caller nothing of its environment (B-ENV).

A platform user (groups paas-ops, paas-deploy, paas-admin) reaches root's pctl only through sudo; pctl decides from
SUDO_UID what it may do (pctl/roles.py). tests/realistic/hostile_env_e2e.py gives such a user the most hostile
environment, home and working directory it can and traces root's pctl and everything it starts: sudo 1.9.15
refused -E, --preserve-env and each of 111 variables on the command line, the root process had root's HOME and
the caller's SUDO_UID, and no program pctl started was given one of them (release/evidence/apex3/hostile_env-sudo.txt;
its control, the same file with `setenv` for `!setenv`, carried 90 of them into root's pctl, PAAS_CONF among them).
That holds as long as the sudoers file says so and pctl's interpreter ignores PYTHON* variables: this test keeps
both true.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SUDOERS = ROOT / "host" / "files" / "sudoers-patuvra"


def rules() -> list[str]:
    return [l.strip() for l in SUDOERS.read_text().splitlines() if l.strip() and not l.lstrip().startswith("#")]


class SudoBoundary(unittest.TestCase):
    def test_the_platform_command_resets_the_environment_and_refuses_setting_it(self):
        defaults = [l for l in rules() if l.startswith("Defaults")]
        self.assertEqual(defaults, ["Defaults!PAAS_PCTL env_reset, !setenv"])

    def test_no_rule_lets_a_caller_keep_or_set_variables(self):
        text = "\n".join(rules())
        for word in ("SETENV", "env_keep", "env_check", "env_file", "env_delete", "!env_reset", "secure_path",
                     "!secure_path", "runcwd", "runchroot", "CWD=", "CHROOT="):
            self.assertNotIn(word, text, word)

    def test_only_pctl_is_granted_and_only_to_the_platform_groups(self):
        grants = [l for l in rules() if not l.startswith(("Defaults", "Cmnd_Alias"))]
        self.assertEqual(sorted(g.split()[0] for g in grants), ["%paas-admin", "%paas-deploy", "%paas-ops"])
        for g in grants:
            self.assertRegex(g, r"^%paas-(ops|deploy|admin)\s+ALL=\(root\)\s+(NOPASSWD:\s+)?PAAS_PCTL$")
        self.assertIn("Cmnd_Alias PAAS_PCTL = /usr/local/sbin/pctl, /usr/local/sbin/pctl *", rules())
        admin = next(g for g in grants if g.startswith("%paas-admin"))
        self.assertNotIn("NOPASSWD", admin)            # admin asks for the password

    def test_pctl_starts_in_isolated_mode(self):
        # -I: PYTHON* variables, the user's site directory and the working directory never reach root's interpreter
        self.assertEqual((ROOT / "pctl" / "entry.py").read_text().splitlines()[0], "#!/usr/bin/python3 -I")



class CallersDirectory(unittest.TestCase):
    """Under sudo, root's pctl starts in the caller's directory. Programs that look there for their own files run
    from / instead: git (a repository found in the working directory) and findmnt (a mount source that is not a
    path resolved against it: what the harness saw in the sandbox)."""

    def test_git_and_findmnt_run_from_the_root_directory(self):
        import importlib.util
        import os
        import sys
        import tempfile
        sys.path.insert(0, str(ROOT / "pctl"))
        spec = importlib.util.spec_from_file_location("pctl_sudo_boundary", ROOT / "pctl" / "pctl.py")
        pctl = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pctl)
        seen = []
        pctl.run = lambda cmd, **kw: seen.append((cmd[0], kw.get("cwd"))) or \
            __import__("subprocess").CompletedProcess(cmd, 0, "", "")
        with tempfile.TemporaryDirectory() as t:
            conf = Path(t) / "platform.toml"
            conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nmemory_budget = "1g"\n'
                            'domain = "poc.test"\n[policy]\nallowed_registries = ["127.0.0.1:5000/"]\nmax_memory = "512m"\n')
            os.environ.setdefault("PAAS_DOCKER_DAEMON_JSON", str(Path(t) / "nodaemon.json"))
            ctx = pctl.Ctx(conf)
            real = pctl.gittrust.ensure_home                       # the shared module: put it back
            self.addCleanup(setattr, pctl.gittrust, "ensure_home", real)
            pctl.gittrust.ensure_home = lambda ctx: Path(t) / "githome"
            pctl.git(ctx, "ls-remote", "https://example.org/x.git")
        self.assertEqual(seen, [("git", "/")])
        src = (ROOT / "pctl" / "pctl.py").read_text()
        self.assertIn('run(["findmnt", "-no", "SOURCE", "/"], check=False, cwd="/")', src)


if __name__ == "__main__":
    unittest.main()
