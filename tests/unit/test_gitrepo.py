"""Repositories on any Git host (gitrepo.py): the addresses accepted, the deploy key each app gets, the SSH host keys
this server trusts and how, and what autodeploy keeps from them. With OpenSSH's sshd installed, a private repository
is read end to end over SSH with an app's own key (skipped otherwise)."""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import autodeploy as ad  # noqa: E402
import gitrepo as gr  # noqa: E402

PAAS = {"name": "shop", "route_service": "web", "port": 3000, "health_path": "/", "env": {"production": {}, "preview": {}}}
SSHD = shutil.which("sshd") or ("/usr/sbin/sshd" if Path("/usr/sbin/sshd").exists() else None)


def ctx_in(tmp: Path):
    (tmp / "state").mkdir(exist_ok=True)
    return types.SimpleNamespace(p={"deploy_key_dir": str(tmp / "keys"), "domain": "example.org"}, state=tmp / "state",
                                 run=tmp / "run", event=lambda *a, **k: None)


class Addresses(unittest.TestCase):
    def test_accepted_forms(self):
        cases = {
            "https://github.com/Acme/shop": ("https", "github", "Acme/shop", "https://github.com/Acme/shop.git"),
            "https://gitlab.com/grp/sub/app.git": ("https", "gitlab", None, "https://gitlab.com/grp/sub/app.git"),
            "git@gitlab.com:grp/app.git": ("ssh", "gitlab", None, "git@gitlab.com:grp/app.git"),
            "git@github.com:Acme/shop.git": ("ssh", "github", "Acme/shop", "git@github.com:Acme/shop.git"),
            "ssh://git@git.example.org:2222/team/app.git": ("ssh", "gitea", None,
                                                            "ssh://git@git.example.org:2222/team/app.git"),
            "https://codeberg.org/me/site": ("https", "gitea", None, "https://codeberg.org/me/site.git"),
            "git@bitbucket.org:ws/repo.git": ("ssh", "bitbucket", None, "git@ssh.bitbucket.org:ws/repo.git"),
            "git@ssh.bitbucket.org:ws/repo.git": ("ssh", "bitbucket", None, "git@ssh.bitbucket.org:ws/repo.git"),
            "github-shop:Acme/shop.git": ("ssh-alias", "github", "Acme/shop", "github-shop:Acme/shop.git"),
        }
        for url, (transport, forge, github, canonical) in cases.items():
            with self.subTest(url=url):
                r = gr.parse(url)
                self.assertEqual((r["transport"], r["forge"], r["github"], r["url"]), (transport, forge, github, canonical))

    def test_refused(self):
        for url in ("http://github.com/a/b", "https://user:pw@" + "github.com/a/b", "https://tok@" + "gitlab.com/a/b",
                    "git@localhost:a/b", "https://github.com/a", "https://github.com/a/b/c", "git@host:../x.git",
                    "ext::sh -c id", "--upload-pack=touch /tmp/x", "file:///etc", "git@host:/abs/path",
                    "ssh://git@host:99999/a/b", "https://exa mple.com/a/b", "git@-host:a/b", ""):
            with self.subTest(url=url), self.assertRaises(gr.RepoError):
                gr.parse(url)

    def test_forge_and_where_to_add_the_key(self):
        self.assertEqual(gr.forge_of("gitlab.example.org"), "gitlab")
        self.assertEqual(gr.forge_of("forgejo.example.org"), "gitea")
        self.assertEqual(gr.forge_of("src.example.org"), "git")
        self.assertEqual(gr.forge_of("src.example.org", "gitlab"), "gitlab")
        with self.assertRaises(gr.RepoError):
            gr.forge_of("x.org", "sourcehut")
        urls = {"git@github.com:A/b.git": "https://github.com/A/b/settings/keys/new",
                "git@gitlab.com:g/s/b.git": "https://gitlab.com/g/s/b/-/settings/repository#js-deploy-keys-settings",
                "git@codeberg.org:me/b.git": "https://codeberg.org/me/b/settings/keys",
                "git@bitbucket.org:w/b.git": "https://bitbucket.org/w/b/admin/access-keys/"}
        for url, want in urls.items():
            with self.subTest(url=url):
                self.assertEqual(gr.add_key_url(gr.parse(url)), want)
        self.assertIsNone(gr.add_key_url(gr.parse("git@src.example.org:a/b.git")))
        self.assertIn("read-only", gr.how_to_add(gr.parse("git@src.example.org:a/b.git")))


class HostKeys(unittest.TestCase):
    def test_built_in_keys_match_the_published_fingerprints(self):
        for host, k in gr.KNOWN.items():
            with self.subTest(host=host):
                self.assertEqual([gr.fingerprint(line) for line in k["keys"]], k["fingerprints"][:len(k["keys"])])
                for line in k["keys"]:
                    p = subprocess.run(["ssh-keygen", "-lf", "-"], input=f"{host} {line}\n", capture_output=True,
                                       text=True)
                    self.assertIn(gr.fingerprint(line), p.stdout)

    def test_built_in_host_is_written_without_asking_anyone(self):
        with tempfile.TemporaryDirectory() as d:
            ctx = ctx_in(Path(d))
            gr.ready(ctx, gr.parse("git@gitlab.com:g/app.git"))
            self.assertEqual(gr.trusted(ctx, "gitlab.com"), gr.KNOWN["gitlab.com"]["fingerprints"])
            self.assertEqual(oct(os.stat(gr.known_hosts(ctx)).st_mode & 0o777), "0o644")

    def test_codeberg_keys_are_kept_only_when_they_match_its_published_fingerprints(self):
        good = {"type": "ssh-ed25519", "key": "ssh-ed25519 AAAA", "fingerprint": gr.KNOWN["codeberg.org"]["fingerprints"][0]}
        bad = {"type": "ssh-ed25519", "key": "ssh-ed25519 BBBB", "fingerprint": "SHA256:" + "B" * 43}
        with tempfile.TemporaryDirectory() as d:
            ctx = ctx_in(Path(d))
            with self.assertRaisesRegex(gr.RepoError, "not trusted"):
                gr.trust(ctx, "codeberg.org", scanner=lambda h, p: [bad])
            self.assertEqual(gr.trusted(ctx, "codeberg.org"), [])
            gr.trust(ctx, "codeberg.org", scanner=lambda h, p: [bad, good])
            self.assertEqual(gr.known_hosts(ctx).read_text(), "codeberg.org ssh-ed25519 AAAA\n")

    def test_any_other_host_needs_the_fingerprint_an_admin_compared(self):
        k = {"type": "ssh-ed25519", "key": "ssh-ed25519 CCCC"}
        k["fingerprint"] = gr.fingerprint(k["key"])
        with tempfile.TemporaryDirectory() as d:
            ctx = ctx_in(Path(d))
            with self.assertRaisesRegex(gr.RepoError, k["fingerprint"].replace("+", r"\+")):
                gr.trust(ctx, "git.example.org", 2222, scanner=lambda h, p: [k])
            with self.assertRaisesRegex(gr.RepoError, "looks like SHA256"):
                gr.trust(ctx, "git.example.org", 2222, "md5:aa", scanner=lambda h, p: [k])
            with self.assertRaisesRegex(gr.RepoError, "not trusted"):
                gr.trust(ctx, "git.example.org", 2222, "SHA256:" + "D" * 43, scanner=lambda h, p: [k])
            r = gr.trust(ctx, "git.example.org", 2222, k["fingerprint"], scanner=lambda h, p: [k])
            self.assertEqual(r["host"], "[git.example.org]:2222")
            self.assertEqual(gr.trusted(ctx, "[git.example.org]:2222"), [k["fingerprint"]])
            self.assertEqual(gr.trusted(ctx, "git.example.org"), [])            # port 22 is another host
            gr.ready(ctx, gr.parse("ssh://git@git.example.org:2222/a/b.git"))           # trusted: nothing to do
            with self.assertRaisesRegex(gr.RepoError, "pctl repo trust git.example.org --port 2223"):
                gr.ready(ctx, gr.parse("ssh://git@git.example.org:2223/a/b.git"))

    def test_ssh_takes_nothing_from_roots_setup(self):
        with tempfile.TemporaryDirectory() as d:
            ctx = ctx_in(Path(d))
            cmd = gr.git_ssh(ctx, Path(d) / "keys" / "shop")
            for opt in ("-F /dev/null", "IdentitiesOnly=yes", "IdentityAgent=none", "StrictHostKeyChecking=yes",
                        "GlobalKnownHostsFile=/dev/null", "UpdateHostKeys=no", "BatchMode=yes",
                        f"UserKnownHostsFile={Path(d) / 'keys' / 'known_hosts'}"):
                self.assertIn(opt, cmd)


class DeployKeys(unittest.TestCase):
    def test_made_once_private_half_root_only_rotated_on_request(self):
        with tempfile.TemporaryDirectory() as d:
            ctx = ctx_in(Path(d))
            k = gr.ensure_key(ctx, "shop")
            self.assertTrue(k["made"])
            self.assertTrue(k["public_key"].startswith("ssh-ed25519 "))
            self.assertIn("deploy shop@example.org", k["public_key"])
            self.assertEqual(oct(os.stat(gr.key_path(ctx, "shop")).st_mode & 0o777), "0o400")
            self.assertEqual(oct(os.stat(gr.key_dir(ctx)).st_mode & 0o777), "0o700")
            self.assertFalse(gr.ensure_key(ctx, "shop")["made"])
            new = gr.ensure_key(ctx, "shop", rotate=True)
            self.assertNotEqual(new["fingerprint"], k["fingerprint"])
            self.assertTrue(gr.remove_key(ctx, "shop"))
            self.assertIsNone(gr.public_key(ctx, "shop"))
            with self.assertRaises(gr.RepoError):
                gr.key_path(ctx, "../root")

    def test_git_errors_said_as_what_to_do(self):
        rp = gr.parse("git@gitlab.com:g/app.git")
        self.assertIn("/-/settings/repository", gr.explain("git@gitlab.com: Permission denied (publickey).", rp))
        self.assertIn("trust it again", gr.explain("Host key verification failed.", rp))
        self.assertIn("SSH address", gr.explain("fatal: could not read Username for 'https://gitlab.com'", rp))


class Autodeploy(unittest.TestCase):
    def test_any_host_is_built_here_and_github_features_stay_on_github(self):
        c = ad.validate("shop", {"repo": "git@gitlab.com:g/shop.git", "build": "server"}, PAAS)
        self.assertEqual((c["repo"], c["github"], c["forge"], c["repo_name"], c["source_url"]),
                         ("git@gitlab.com:g/shop.git", None, "gitlab", "gitlab.com/g/shop", "https://gitlab.com/g/shop"))
        self.assertEqual(c["git"]["app"], "shop")
        self.assertEqual(c["git"]["transport"], "ssh")
        with self.assertRaisesRegex(ad.AutodeployError, "built on this server"):
            ad.validate("shop", {"repo": "https://gitlab.com/g/shop"}, PAAS)
        with self.assertRaisesRegex(ad.AutodeployError, "previews follow GitHub"):
            ad.validate("shop", {"repo": "https://gitlab.com/g/shop", "build": "server", "previews": True}, PAAS)
        c = ad.validate("shop", {"repo": "git@github.com:Acme/shop.git", "build": "server", "previews": True}, PAAS)
        self.assertEqual((c["github"], c["source_url"]), ("Acme/shop", "https://github.com/Acme/shop"))
        legacy = ad.validate("shop", {"repo": "github-shop:Acme/shop.git", "build": "server"}, PAAS)
        self.assertEqual((legacy["repo"], legacy["github"], legacy["git"]["transport"]),
                         ("github-shop:Acme/shop.git", "Acme/shop", "ssh-alias"))

    def test_git_uses_the_apps_key_and_refuses_before_it_exists(self):
        with tempfile.TemporaryDirectory() as d:
            ctx = ctx_in(Path(d))
            c = ad.validate("shop", {"repo": "git@gitlab.com:g/shop.git", "build": "server"}, PAAS)
            env = ad._git_env(ctx, c["git"])
            self.assertIn(f"-i {gr.key_path(ctx, 'shop')}", env["GIT_SSH_COMMAND"])
            self.assertNotIn("/root/.ssh/config", env["GIT_SSH_COMMAND"])
            self.assertIn("/root/.ssh/config", ad._git_env(ctx)["GIT_SSH_COMMAND"])      # aliases keep root's setup
            with self.assertRaisesRegex(ad.AutodeployError, "pctl repo key shop"):
                ad.branch_head(ctx, c)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipUnless(SSHD and os.geteuid() == 0, "needs OpenSSH's sshd and root (a throwaway sshd on loopback)")
class EndToEnd(unittest.TestCase):
    """A private repository on a Git server of its own: unknown host, wrong fingerprint refused, the compared one
    trusted, the key added, then read, fetched and built from; a changed host key stops it."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.t = Path(self.tmp.name)
        os.chmod(t, 0o755)
        self.port = _free_port()
        for f in ("a", "b"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(t / f"host_{f}")], check=True)
        (t / "authorized_keys").write_text("")
        user = os.environ.get("USER") or "root"
        self.repo = t / "srv" / "team" / "site.git"
        w = t / "w"
        w.mkdir()
        (w / "index.html").write_text("<p>hi")
        env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "HOME": str(t)}
        for a in (["init", "-q", "-b", "main"], ["add", "-A"],
                  ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "x"]):
            subprocess.run(["git", "-C", str(w), *a], check=True, env=env)
        subprocess.run(["git", "clone", "-q", "--bare", str(w), str(self.repo)], check=True, env=env)
        self.url = f"ssh://root@127.0.0.1:{self.port}{self.repo}"
        self.start("a")

    def start(self, key: str):
        if getattr(self, "proc", None):
            self.proc.terminate()
            self.proc.wait(5)
        conf = self.t / "sshd_config"
        conf.write_text(f"Port {self.port}\nListenAddress 127.0.0.1\nHostKey {self.t / ('host_' + key)}\n"
                        f"PidFile {self.t / 'sshd.pid'}\nAuthorizedKeysFile {self.t / 'authorized_keys'}\n"
                        "PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\nStrictModes no\n"
                        "PermitRootLogin prohibit-password\n")
        Path("/run/sshd").mkdir(exist_ok=True)
        self.proc = subprocess.Popen([SSHD, "-D", "-e", "-f", str(conf)], stderr=subprocess.DEVNULL)
        for _ in range(50):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", self.port)) == 0:
                    return
            time.sleep(0.1)

    def tearDown(self):
        self.proc.terminate()
        self.proc.wait(5)
        self.tmp.cleanup()

    def test_connect_read_and_fetch(self):
        import builder as bd
        ctx = ctx_in(self.t)
        r = gr.inspect(ctx, "site", self.url)
        self.assertEqual(r["state"], "host")
        fp = r["keys"][0]["fingerprint"]
        self.assertEqual(fp, gr.fingerprint((self.t / "host_a.pub").read_text()))
        with self.assertRaises(gr.RepoError):
            gr.inspect(ctx, "site", self.url, "SHA256:" + "A" * 43)
        r = gr.inspect(ctx, "site", self.url, fp)
        self.assertEqual(r["state"], "key")
        self.assertIn("deploy key", r["error"])
        (self.t / "authorized_keys").write_text(r["key"]["public_key"] + "\n")
        r = gr.inspect(ctx, "site", self.url)
        self.assertEqual((r["state"], r["default_branch"], r["branches"]), ("ok", "main", ["main"]))
        cfg = ad.validate("site", {"repo": self.url, "build": "server"}, PAAS)
        head = ad.branch_head(ctx, cfg)
        tree, _ = ad.tree_of(ctx, "site", cfg, head)
        plan = bd.source_tar(ctx, "site", {"app": "site", "commit": head, "tree": tree, "cfg": bd.job_cfg(cfg)},
                             self.t / "s.tar")
        self.assertEqual(plan["stack"], "static")
        self.start("b")                                         # the host's key changes: nothing is read
        with self.assertRaisesRegex(ad.AutodeployError, "not the one this server trusts"):
            ad.branch_head(ctx, cfg)


if __name__ == "__main__":
    unittest.main()
