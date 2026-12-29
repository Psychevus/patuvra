"""Where root may run git (pctl/gittrust.py, Review #8 R8-11): a repository's own config names programs git runs, so
root never runs git in, or against, a repository below a tree the console broker can write. The real-git tests fail
on 0.20.0, where the state repository and the build caches lived in /var/lib/paas."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import autodeploy as ad  # noqa: E402
import gittrust  # noqa: E402
import signers  # noqa: E402
import pctl  # noqa: E402

GIT_ENV = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "HOME": "/"}


def bare(path: Path) -> Path:
    subprocess.run(["git", "init", "-q", "--bare", str(path)], check=True, env=GIT_ENV)
    return path


class Base(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        self.state, self.run, self.build = self.t / "lib-paas", self.t / "run-paas", self.t / "lib-paas-build"
        for d in (self.state, self.run, self.build):
            d.mkdir()
        self.ctx = types.SimpleNamespace(state=self.state, run=self.run, build_root=self.build,
                                         git_home=self.t / "lib-paas-git")
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("PAAS_SANDBOXED", None)


class TheStateRepositorysKey(Base):
    """A private state repository is read with /etc/paas/keys/deploy_key. Only the units named it, so the same command typed
    by a person could not read what the timer reads."""

    def setUp(self):
        super().setUp()
        self.ctx.etc_dir = self.t / "etc"
        (self.ctx.etc_dir / "keys").mkdir(parents=True)
        os.environ.pop("GIT_SSH_COMMAND", None)

    def test_a_command_typed_by_a_person_uses_the_key_of_the_units(self):
        self.assertIsNone(gittrust.ssh_command(self.ctx))                      # no key: git's own way, as before
        (self.ctx.etc_dir / "keys" / "deploy_key").write_text("x")
        got = gittrust.ssh_command(self.ctx).replace(str(self.ctx.etc_dir), "/etc/paas")
        units = Path(__file__).resolve().parents[2] / "host" / "systemd"
        self.assertTrue(got.endswith(" " + gittrust.SSH_PATIENT))              # which a unit's own is given as well: below
        got = got.removesuffix(" " + gittrust.SSH_PATIENT)
        self.assertIn(f'Environment="GIT_SSH_COMMAND={got}"', (units / "paas-reconcile.service").read_text())

    def test_git_gets_it_and_the_units_word_comes_first(self):
        (self.ctx.etc_dir / "keys" / "deploy_key").write_text("x")
        seen, ctx = [], types.SimpleNamespace(**vars(self.ctx), p={})
        with mock.patch.object(pctl, "run", lambda cmd, **k: seen.append(k["env"].get("GIT_SSH_COMMAND"))), \
                mock.patch.object(gittrust, "ensure_home", lambda ctx: self.t):
            pctl.git(ctx, "ls-remote", "git@git.example.com:me/state.git")
            os.environ["GIT_SSH_COMMAND"] = "ssh -i /other"
            pctl.git(ctx, "ls-remote", "git@git.example.com:me/state.git")
        self.assertIn("deploy_key", seen[0])
        self.assertEqual(seen[1], f"ssh -i /other {gittrust.SSH_PATIENT}")

    def test_not_in_the_broker(self):
        (self.ctx.etc_dir / "keys" / "deploy_key").write_text("x")
        os.environ["PAAS_SANDBOXED"] = "1"
        self.assertIsNone(gittrust.ssh_command(self.ctx))


class Check(Base):
    def refused(self, *args) -> bool:
        try:
            gittrust.check(self.ctx, list(args))
        except gittrust.GitTrustError:
            return True
        return False

    def test_a_repository_below_any_broker_tree_is_refused(self):
        for tree in (self.state, self.run, self.build):
            self.assertTrue(self.refused("-C", str(tree / "x.git"), "fetch", "--", "https://example.test/r"), tree)
            self.assertTrue(self.refused("--git-dir", str(tree / "x.git"), "cat-file", "-e", "HEAD"), tree)
            self.assertTrue(self.refused(f"--work-tree={tree}/w", "checkout", "-f"), tree)

    def test_clone_and_init_targets_are_repositories(self):
        self.assertTrue(self.refused("clone", "--quiet", "--branch", "main", "https://e.test/r", str(self.run / "t")))
        self.assertTrue(self.refused("init", "--quiet", "--bare", str(self.state / "autodeploy/src/a.git")))
        self.assertFalse(self.refused("init", "--quiet", "--bare", str(self.ctx.git_home / "src/a.git")))

    def test_a_local_remote_below_a_broker_tree_is_refused(self):
        """upload-pack and receive-pack run in that repository with its config (alternateRefsCommand, hooks)."""
        home = str(self.ctx.git_home / "repo")
        self.assertTrue(self.refused("-C", home, "fetch", "--", str(self.state / "src.git"), "+refs/heads/m:refs/x"))
        self.assertTrue(self.refused("-C", home, "push", "file://" + str(self.run / "o.git"), "HEAD:main"))
        self.assertTrue(self.refused("clone", str(self.build / "o.git"), str(self.t / "w")))
        self.assertFalse(self.refused("-C", home, "fetch", "--", "/srv/git/state.git", "+refs/heads/main:refs/x"))

    def test_root_s_own_places_pass(self):
        self.assertFalse(self.refused("-C", str(self.ctx.git_home / "repo"), "checkout", "--force", "--detach", "x"))
        self.assertFalse(self.refused("-C", str(self.t / "tmp" / "state"), "add", "--", "apps/a.toml"))

    def test_inside_the_broker_s_own_sandbox_nothing_is_refused(self):
        os.environ["PAAS_SANDBOXED"] = "1"
        self.assertFalse(self.refused("-C", str(self.state / "autodeploy/src/a.git"), "fetch"))
        self.assertEqual(gittrust.tmp_base(self.ctx), str(self.run))
        self.assertEqual(gittrust.src_cache(self.ctx, "a"), self.state / "autodeploy" / "src" / "a.git")

    def test_root_s_caches_and_temporary_clones_are_outside_the_broker_trees(self):
        self.assertIsNone(gittrust.tmp_base(self.ctx))
        self.assertEqual(gittrust.src_cache(self.ctx, "a"), self.ctx.git_home / "src" / "a.git")
        self.assertEqual(ad.src_cache(self.ctx, "a"), self.ctx.git_home / "src" / "a.git")
        st = os.lstat(self.ctx.git_home)
        self.assertEqual(st.st_mode & 0o077, 0)

    def test_a_git_home_inside_a_broker_tree_is_refused(self):
        self.ctx.git_home = self.state / "git"
        with self.assertRaises(gittrust.GitTrustError):
            gittrust.ensure_home(self.ctx)


class Layout(Base):
    def ctx_with(self, extra: str = "") -> pctl.Ctx:
        conf = self.t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.state}"\nrun_dir = "{self.run}"\nbuild_dir = "{self.build}"\n'
                        + extra)
        return pctl.Ctx(conf)

    def test_the_default_repository_is_root_s_own(self):
        ctx = self.ctx_with()
        self.assertEqual(ctx.git_home, Path(str(self.state) + "-git"))
        self.assertEqual(ctx.repo, ctx.git_home / "repo")
        self.assertIsNone(ctx.repo_ignored)

    def test_the_old_default_below_the_state_tree_is_not_used(self):
        """0.20's default (/var/lib/paas/repo), set in a platform.toml: ignored, and audit says so."""
        ctx = self.ctx_with(f'repo_dir = "{self.state}/repo"\n')
        self.assertEqual(ctx.repo, ctx.git_home / "repo")
        self.assertEqual(ctx.repo_ignored, self.state / "repo")

    def test_a_git_dir_inside_a_broker_tree_falls_back(self):
        ctx = self.ctx_with(f'git_dir = "{self.run}/git"\n')
        self.assertEqual(ctx.git_home, Path(str(self.state) + "-git"))

    def test_a_repository_elsewhere_is_kept(self):
        ctx = self.ctx_with(f'repo_dir = "{self.t}/srv/state"\n')
        self.assertEqual(ctx.repo, self.t / "srv" / "state")


@unittest.skipUnless(shutil.which("git"), "needs git")
class RealGit(Base):
    """A broker's config line in a repository below its tree must never run as root."""

    def plant(self, gitdir: Path) -> Path:
        marker = self.t / "RAN"
        prog = self.state / ".prog"
        prog.write_text(f"#!/bin/sh\nid -u >> {marker}\nexit 1\n")
        prog.chmod(0o755)
        alt = bare(self.t / "alt.git")
        with (gitdir / "config").open("a") as f:
            f.write(f"[core]\n\talternateRefsCommand = {prog}\n\tfsmonitor = {prog}\n")
        (gitdir / "objects" / "info").mkdir(parents=True, exist_ok=True)
        (gitdir / "objects" / "info" / "alternates").write_text(f"{alt}/objects\n")
        return marker

    def origin(self) -> Path:
        o = bare(self.t / "origin.git")
        w = self.t / "w"
        subprocess.run(["git", "clone", "-q", str(o), str(w)], check=True, env=GIT_ENV, capture_output=True)
        (w / "f").write_text("x\n")
        for argv in (["add", "f"], ["-c", "user.name=t", "-c", "user.email=t@e.test", "commit", "-qm", "x"],
                     ["push", "-q", "origin", "HEAD:main"]):
            subprocess.run(["git", "-C", str(w), *argv], check=True, env=GIT_ENV, capture_output=True)
        return o

    def test_root_s_git_does_not_fetch_into_a_trapped_cache(self):
        cache = bare(self.state / "autodeploy" / "src" / "a.git")
        marker = self.plant(cache)
        o = self.origin()
        with self.assertRaises(ad.AutodeployError):
            ad._git(self.ctx, "-C", str(cache), "fetch", "--quiet", "--", str(o), "+refs/heads/main:refs/x")
        self.assertFalse(marker.exists())

    def test_pctl_git_refuses_the_trapped_state_checkout(self):
        repo = self.state / "repo"
        subprocess.run(["git", "clone", "-q", "--no-checkout", str(self.origin()), str(repo)], check=True,
                       env=GIT_ENV, capture_output=True)
        marker = self.plant(repo / ".git")
        ctx = types.SimpleNamespace(**vars(self.ctx), p={})
        with self.assertRaises(pctl.PctlError):
            pctl.git(ctx, "-C", str(repo), "fetch", "--quiet", "origin")
        self.assertFalse(marker.exists())


@unittest.skipUnless(shutil.which("git") and shutil.which("gpg"), "needs git and gpg")
class Signatures(Base):
    """R8-13: a PGP-signed commit carrying the SSH marker in its message, checked with a keyring the broker filled,
    was trusted as "allowed signer" on 0.20.0 (the keyring was /run/paas/gnupg-empty; any exit 0 counted)."""

    def test_commit_signature_reads_the_header_only(self):
        body = ("tree 1\nauthor a\ngpgsig -----BEGIN SSH SIGNATURE-----\n abc\n -----END SSH SIGNATURE-----\n\n"
                "msg -----BEGIN PGP SIGNATURE-----\n")
        self.assertTrue(signers.commit_signature(body).startswith("-----BEGIN SSH SIGNATURE-----"))
        self.assertIsNone(signers.commit_signature("tree 1\n\n-----BEGIN SSH SIGNATURE-----\n"))

    def test_a_pgp_commit_with_the_ssh_marker_is_not_trusted_whatever_the_keyring(self):
        att = self.t / "attacker-gnupg"
        att.mkdir(mode=0o700)
        g = {**GIT_ENV, "GNUPGHOME": str(att)}
        subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--quick-gen-key",
                        "evil@example.test", "ed25519", "sign", "never"], env=g, check=True, capture_output=True)
        repo = self.t / "srv-state"
        subprocess.run(["git", "init", "-q", str(repo)], env=GIT_ENV, check=True)
        (repo / "f").write_text("x")
        subprocess.run(["git", "-C", str(repo), "add", "f"], env=GIT_ENV, check=True)
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=e", "-c", "user.email=evil@example.test", "-c",
                        "user.signingkey=evil@example.test", "commit", "-q", "-S", "-m",
                        "deploy\n\n-----BEGIN SSH SIGNATURE-----\n"], env=g, check=True, capture_output=True)
        pub = subprocess.run(["gpg", "--export", "evil@example.test"], env=g, check=True, capture_output=True).stdout
        allowed = self.t / "allowed_signers"
        allowed.write_text("")
        ctx = types.SimpleNamespace(**vars(self.ctx), p={"allowed_signers": str(allowed)})
        for keyring in (self.run / "gnupg-empty", self.ctx.git_home / "gnupg-empty"):   # 0.20's and 0.21's
            keyring.mkdir(parents=True, exist_ok=True, mode=0o700)
            subprocess.run(["gpg", "--batch", "--import"], input=pub, env={**GIT_ENV, "GNUPGHOME": str(keyring)},
                           check=True, capture_output=True)
        self.assertIsNone(pctl.ssh_signed_by_allowed(ctx, repo, "HEAD"))


@unittest.skipUnless(shutil.which("git"), "needs git")
class AppliedFloor(Base):
    """R8-14: the commit root last applied was read from the state tree. A broker that wrote an unsigned head there
    made reconcile skip the signature check ("already applied"); on 0.20.0 sync_repo applied it."""

    def setUp(self):
        super().setUp()
        self.origin = bare(self.t / "origin.git")
        w = self.t / "w"
        subprocess.run(["git", "clone", "-q", str(self.origin), str(w)], check=True, env=GIT_ENV, capture_output=True)
        (w / "apps").mkdir()
        (w / "apps" / "x.toml").write_text("x = 1\n")
        for argv in (["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@e.test", "commit", "-qm", "unsigned"],
                     ["push", "-q", "origin", "HEAD:main"]):
            subprocess.run(["git", "-C", str(w), *argv], check=True, env=GIT_ENV, capture_output=True)
        self.head = subprocess.run(["git", "-C", str(w), "rev-parse", "HEAD"], env=GIT_ENV, capture_output=True,
                                   text=True, check=True).stdout.strip()
        (self.t / "allowed_signers").write_text("")
        conf = self.t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.state}"\nrun_dir = "{self.run}"\nbuild_dir = "{self.build}"\n'
                        f'repo_url = "{self.origin}"\nrepo_branch = "main"\nrequire_signed_commits = true\n'
                        f'allowed_signers = "{self.t}/allowed_signers"\n')
        self.pctx = pctl.Ctx(conf)
        self.pctx.event = lambda *a, **k: None

    def test_an_unsigned_head_written_into_the_state_copy_is_still_checked(self):
        (self.state / "last_commit").write_text(self.head + "\n")          # the broker
        with self.assertRaises(pctl.PctlError) as e:
            pctl.sync_repo(self.pctx)
        self.assertIn("refused", str(e.exception))

    def test_root_s_own_record_is_below_its_git_home(self):
        self.assertEqual(pctl.applied_floor(self.pctx), self.pctx.git_home / "last_commit")


if __name__ == "__main__":
    unittest.main()
