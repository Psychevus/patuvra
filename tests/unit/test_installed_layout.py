"""What release gate 0.23.0 r1 found on installed servers, where the sandbox's layout had hidden it.

* Bridge answered 500 on /api/overview, /api/deployments, /api/doctor and /api/app/settings: the broker's own user
  (A-BROKER-UID step 3b) could not open root's state repository below its 0700 git home (R8-11), which the broker read
  as root up to 0.23. The broker now has read on the repository and traverse on the git home above it, nothing else
  there, and root clones into a directory that already carries the entry (brokeraccess.repo_plan, pctl.sync_repo).
* A second bootstrap run was never "changed=0" (T01): its chmods of /var/lib/paas, /var/lib/paas/caddy and five
  /etc/paas directories set the ACL's mask, so `pctl broker-access apply` set 7 entries again on every run.
* metrics.db, made by sqlite (0644), gave the broker read only where the state tree's plan gives read and write
  (T39: `pctl broker-access check` listed it until the next apply).
* T39 printed nothing for a refused write (dash ends the shell when a redirection on `:` fails).

Run as root on a filesystem with POSIX ACLs, with the group paas-broker; otherwise the functional part is skipped.
"""
import grp
import importlib.util
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import asroot  # noqa: E402
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
sys.modules.setdefault("pctl", pctl)
spec.loader.exec_module(pctl)
import samples  # noqa: E402
import brokeraccess as ba  # noqa: E402

NOBODY = 65534
GIT_ENV = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "LC_ALL": "C"}


def broker_gid() -> int | None:
    try:
        return grp.getgrnam(ba.USER).gr_gid
    except KeyError:
        return None


def acl_ok(d: Path) -> bool:
    probe = d / ".acl-probe"
    probe.mkdir()
    try:
        os.setxattr(probe, ba.ACCESS, ba.access_acl(0o700, NOBODY, 5), follow_symlinks=False)
        return True
    except OSError:
        return False
    finally:
        probe.rmdir()


def as_broker(g: int, *cmd: str) -> bool:
    """cmd as another user in the broker's group only; True when it succeeded."""
    return subprocess.run(["setpriv", f"--reuid={NOBODY}", f"--regid={g}", "--clear-groups", *cmd],
                          capture_output=True).returncode == 0


class Installed(unittest.TestCase):
    """A state tree, a run tree and root's git home as bootstrap leaves them, `pctl broker-access apply` done."""

    def setUp(self):
        asroot.need(self, "it becomes another user")
        if not shutil.which("setpriv") or broker_gid() is None:
            self.skipTest(f"needs setpriv and the group {ba.USER}")
        self.g = broker_gid()
        self.old_umask = os.umask(0o077)                  # pctl's own (cli.py)
        self.addCleanup(os.umask, self.old_umask)
        self.t = Path(tempfile.mkdtemp(dir="/var/tmp"))
        self.addCleanup(shutil.rmtree, self.t, True)
        os.chmod(self.t, 0o711)
        if not acl_ok(self.t):
            self.skipTest(f"no POSIX ACLs on {self.t}")
        self.state, self.run, self.build, self.git = (self.t / x for x in ("state", "run", "build", "git"))
        for d in (self.state, self.run, self.build / "records", self.git):
            d.mkdir(parents=True)
        os.chmod(self.git, 0o700)                         # bootstrap: install -d -m 0700 /var/lib/paas-git
        os.chmod(self.build, 0o711)
        (self.git / "src" / "shop.git").mkdir(parents=True)       # an app's source cache
        (self.git / "src" / "shop.git" / "HEAD").write_text("ref: refs/heads/main\n")
        self.origin = self.t / "origin.git"
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(self.origin)], check=True, env=GIT_ENV)
        self.work = self.t / "w"
        subprocess.run(["git", "clone", "-q", str(self.origin), str(self.work)], check=True, env=GIT_ENV,
                       capture_output=True)
        self.commit({"apps/shop/paas.toml": 'name = "shop"\n'})
        (self.t / "allowed_signers").write_text("")
        conf = self.t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.state}"\nrun_dir = "{self.run}"\nbuild_dir = "{self.build}"\n'
                        f'git_dir = "{self.git}"\nrepo_url = "{self.origin}"\nrepo_branch = "main"\n'
                        f'require_signed_commits = false\nallowed_signers = "{self.t}/allowed_signers"\n')
        self.ctx = pctl.Ctx(conf)
        self.ctx.event = lambda *a, **k: None
        self.ctx.etc_dir = self.t / "etc"                 # no /etc/paas of the host's in the plan
        ba.apply(self.ctx, self.g)                        # bootstrap, before the state repository exists

    def commit(self, files: dict) -> None:
        for rel, text in files.items():
            (self.work / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.work / rel).write_text(text)
        for argv in (["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-qm", "s"],
                     ["push", "-q", "origin", "HEAD:main"]):
            subprocess.run(["git", "-C", str(self.work), *argv], check=True, env=GIT_ENV, capture_output=True)


@unittest.skipUnless(shutil.which("git"), "needs git")
class StateRepository(Installed):
    def test_the_broker_reads_the_repository_root_cloned_after_bootstrap(self):
        pctl.sync_repo(self.ctx)
        repo = self.ctx.repo
        self.assertEqual(repo, self.git / "repo")
        self.assertTrue(as_broker(self.g, "cat", str(repo / "apps" / "shop" / "paas.toml")),
                        "the broker cannot read the state repository (Bridge's overview answered 500)")
        self.assertTrue(as_broker(self.g, "ls", str(repo / "apps")))
        self.assertFalse(as_broker(self.g, "touch", str(repo / "apps" / "x")), "read only (R8-11)")
        self.assertEqual(ba.check(self.ctx, self.g), [])

    def test_what_a_later_pull_adds_is_readable_too(self):
        pctl.sync_repo(self.ctx)
        self.commit({"apps/blog/paas.toml": 'name = "blog"\n', "apps/blog/compose.yaml": "services: {}\n"})
        pctl.sync_repo(self.ctx)
        self.assertTrue(as_broker(self.g, "cat", str(self.ctx.repo / "apps" / "blog" / "compose.yaml")))
        self.assertEqual(ba.check(self.ctx, self.g), [])

    def test_a_repository_an_older_version_cloned_gets_its_entries_from_apply(self):
        os.umask(0o077)
        subprocess.run(["git", "clone", "-q", str(self.origin), str(self.git / "repo")], check=True, env=GIT_ENV,
                       capture_output=True)                        # 0.22.0's clone: no entry anywhere
        self.assertFalse(as_broker(self.g, "cat", str(self.git / "repo" / "apps" / "shop" / "paas.toml")))
        self.assertTrue(ba.check(self.ctx, self.g), "check says what the broker cannot read")
        ba.apply(self.ctx, self.g)                                  # the upgrade's bootstrap
        self.assertTrue(as_broker(self.g, "cat", str(self.git / "repo" / "apps" / "shop" / "paas.toml")))
        self.assertEqual(ba.check(self.ctx, self.g), [])

    def test_nothing_else_of_root_s_git_home(self):
        pctl.sync_repo(self.ctx)
        self.assertTrue((self.git / "last_commit").is_file(), "root's applied-commit floor (R8-14)")
        self.assertFalse(as_broker(self.g, "ls", str(self.git)), "the git home: traverse, not list")
        self.assertFalse(as_broker(self.g, "cat", str(self.git / "last_commit")))
        self.assertFalse(as_broker(self.g, "cat", str(self.git / "src" / "shop.git" / "HEAD")))
        self.assertEqual([p for p, how, below in ba.plan(self.ctx) if self.git in p.parents or p == self.git],
                         [self.git, self.git / "repo"])

    def test_the_broker_s_git_reads_root_s_repository(self):
        """git calls a repository of another user's dubious: inside the broker, root's state repository only is
        named safe (onboarding's launch progress asks it whether a commit was applied)."""
        seen = []
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}), \
                mock.patch.object(pctl, "run", side_effect=lambda argv, **k: seen.append(argv)):
            pctl.git(self.ctx, "-C", str(self.ctx.repo), "rev-parse", "HEAD", check=False)
        self.assertIn(f"safe.directory={self.ctx.repo}", seen[0])
        seen.clear()
        with mock.patch.object(pctl, "run", side_effect=lambda argv, **k: seen.append(argv)):
            pctl.git(self.ctx, "-C", str(self.ctx.repo), "rev-parse", "HEAD", check=False)
        self.assertFalse(any(str(a).startswith("safe.directory") for a in seen[0]), "root: never")


class MetricsDatabase(Installed):
    def test_root_makes_it_with_the_broker_s_read_and_write_entry(self):
        with mock.patch.object(pctl, "status", side_effect=RuntimeError("stop after the database is made")):
            with self.assertRaises(RuntimeError):
                samples.collect(pctl, self.ctx)
        db = samples.db_path(self.ctx)                  # root's own directory since R11-23, read for the broker
        self.assertTrue(db.is_file())
        self.assertEqual(ba.group_perm(db, self.g), 4, "sqlite's 0644 left the broker no entry of its plan (T39)")
        self.assertNotIn(str(db), [m["path"] for m in ba.check(self.ctx, self.g)])
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE IF NOT EXISTS samples (ts INTEGER, scope TEXT, key TEXT, value REAL)")
        con.commit()
        con.close()
        self.assertTrue(as_broker(self.g, sys.executable, "-I", "-c",
                                  f"import sqlite3; sqlite3.connect('file:{db}?mode=ro', uri=True)"
                                  ".execute('SELECT count(*) FROM samples').fetchall()"))

    def test_a_link_there_is_not_followed(self):
        target = self.t / "elsewhere"
        target.write_text("root's\n")
        os.symlink(target, self.state / "metrics.db")
        samples.root_db(pctl, self.ctx)                         # the old name: not opened through (R11-23 for sqlite's open)
        self.assertEqual(target.read_text(), "root's\n")
        self.assertEqual(ba._get(target, ba.ACCESS), [])


class BootstrapModes(Installed):
    """host/bootstrap.sh sets the modes of the trees the broker shares and keeps the ACL's mask (dir_mode)."""

    def dir_mode(self, path: Path, mode: str) -> None:
        text = (ROOT / "host" / "bootstrap.sh").read_text()
        fn = re.search(r"^dir_mode\(\) \{\n.*?^\}\n", text, re.S | re.M)
        self.assertIsNotNone(fn, "bootstrap.sh has no dir_mode")
        subprocess.run(["bash", "-c", fn.group(0) + 'dir_mode "$1" "$2"', "_", str(path), mode], check=True)

    def test_a_second_run_sets_no_entry_again(self):
        caddy = self.state / "caddy"
        caddy.mkdir()
        etc = self.t / "etc" / "integrations"
        etc.mkdir(parents=True)
        ba.apply(self.ctx, self.g)
        for path, mode in ((self.state, "0711"), (caddy, "0711"), (etc, "0700")):
            self.dir_mode(path, mode)
        self.assertEqual(ba.apply(self.ctx, self.g)["changed"], 0,
                         "bootstrap's chmods took the broker's access away again (T01: 7 entries on every run)")
        self.assertEqual(os.stat(self.state).st_mode & 0o707, 0o701, "the proxy's uid: traverse only")
        self.assertEqual(os.stat(etc).st_mode & 0o707, 0o700)

    def test_without_an_acl_the_mode_as_given(self):
        d = self.t / "plain"
        d.mkdir(mode=0o755)
        self.dir_mode(d, "0711")
        self.assertEqual(os.stat(d).st_mode & 0o777, 0o711)
        self.dir_mode(self.t / "new", "0700")
        self.assertEqual(os.stat(self.t / "new").st_mode & 0o777, 0o700)

    def test_bootstrap_uses_it_for_every_shared_tree_it_chmods(self):
        text = (ROOT / "host" / "bootstrap.sh").read_text()
        self.assertNotIn("os.fchmod(fd, 0o711)", text)
        self.assertNotRegex(text, r"install -d -m 0700 /etc/paas/integrations")
        self.assertIn('dir_mode "$d" 0711', text)
        self.assertIn('dir_mode "$d" 0700', text)


class AcceptanceShell(unittest.TestCase):
    def test_a_refused_write_prints_no(self):
        """In dash a failed redirection on the special builtin `:` ends the shell before `|| echo no`: T39 printed
        nothing where the broker was refused (gate 0.23.0 r1). In a subshell it prints "no"."""
        text = (ROOT / "tests" / "acceptance" / "run.sh").read_text()
        self.assertNotRegex(text, r"sh -c ': >")
        asroot.need(self, "it becomes another user")
        if not shutil.which("dash"):
            self.skipTest("needs dash")
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        os.chmod(d, 0o700)
        out = subprocess.run(["setpriv", f"--reuid={NOBODY}", f"--regid={NOBODY}", "--clear-groups", "dash", "-c",
                              f"(: > {d}/x) 2>/dev/null && echo YES || echo no"], capture_output=True, text=True)
        self.assertEqual(out.stdout.strip(), "no")

    def test_the_install_test_pauses_the_host_s_timers_around_the_realistic_tests(self):
        text = (ROOT / "poc" / "install-test-guest.sh").read_text()
        steps = [ln for ln in text.splitlines() if ln.startswith(("step ", "for t in \"${REALISTIC"))]
        names = [ln.split('"')[1] if ln.startswith("step ") else "LOOP" for ln in steps]
        i = names.index("LOOP")
        self.assertEqual(names[i - 1], "realistic: the host's timers paused")
        self.assertEqual(names[i + 1], "realistic: the host's timers started again")


if __name__ == "__main__":
    unittest.main()
