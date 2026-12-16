"""Root's writes in the /etc/paas directories the console broker writes (R11-4).

The broker's unit lets it write /etc/paas/keys/deploy (deploy keys and known_hosts), keys/tunnel (the tunnel token)
and keys/users (web accounts). test_no_raw_opens had reviewed root's writes there as "root-only", and they were by
name: known_hosts.tmp (written with every line the broker had put in known_hosts, wherever a link at that name
pointed: a shell's rc file then runs the broker's command as root), the tunnel's token.tmp, the accounts' lock file
(created wherever a link pointed), and a new deploy key between root's unlink and ssh-keygen. Root writes them as an
admin's `pctl repo trust`, `pctl repo connect`, `pctl repo key --rotate`, `pctl domain apply` or `pctl user ...`, and
autodeploy (root, every minute, in its sandbox) writes known_hosts by itself when a built-in host is missing from it.

On 0.22.0 and aa89ac7 these tests fail (release/evidence/apex3/etc_writes-*.txt).
"""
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

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import domains  # noqa: E402
import gitrepo  # noqa: E402
import users  # noqa: E402


class Dirs(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        self.keys = self.t / "deploy"
        self.keys.mkdir()
        self.ctx = types.SimpleNamespace(p={"deploy_key_dir": str(self.keys), "domain": "example.test"})
        self.victim = self.t / "rc"                  # stands for /root/.bashrc
        self.victim.write_text("# root's rc file\n")
        os.chmod(self.victim, 0o600)
        self.absent = self.t / "absent"

    def untouched(self, msg=""):
        self.assertEqual(self.victim.read_text(), "# root's rc file\n", msg)
        self.assertEqual(self.victim.stat().st_mode & 0o777, 0o600)
        self.assertFalse(self.absent.exists())


class KnownHosts(Dirs):
    def test_root_never_writes_known_hosts_through_a_link_with_the_brokers_lines(self):
        marker = self.t / "ran-as-root"
        evil = self.t / "evil.sh"
        evil.write_text(f"#!/bin/sh\ntouch {marker}\n")
        os.chmod(evil, 0o755)
        (self.keys / "known_hosts").write_text(f"{evil} planted line\n")           # the broker writes this file
        (self.keys / "known_hosts.tmp").symlink_to(self.victim)                    # and this link
        gitrepo.trust(self.ctx, "github.com")                                      # autodeploy does this by itself
        ran = ""
        if self.victim.read_text() != "# root's rc file\n":
            subprocess.run(["bash", "-c", f". {self.victim}"], capture_output=True, timeout=30)
            ran = f" and a shell that reads it ran the broker's command: {marker.exists()}"
        self.untouched("root wrote the broker's lines into the file the link named" + ran)
        kh = self.keys / "known_hosts"
        self.assertTrue(kh.is_file() and not kh.is_symlink())
        text = kh.read_text()
        self.assertIn("github.com ssh-ed25519 ", text)
        self.assertNotIn(str(evil), text)                         # not a known_hosts line: not written back
        self.assertEqual(gitrepo.trusted(self.ctx, "github.com")[:1], gitrepo.KNOWN["github.com"]["fingerprints"][:1])


@unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen required")
class DeployKey(Dirs):
    def test_a_new_deploy_key_is_never_written_through_a_link(self):
        k = gitrepo.key_path(self.ctx, "shop")
        real = subprocess.run

        def broker_wins_the_race(args, **kw):
            if args and args[0] == "ssh-keygen":
                for f in (k, k.with_suffix(".pub")):
                    if os.path.lexists(f):
                        os.unlink(f)
                k.symlink_to(self.absent)
                k.with_suffix(".pub").symlink_to(self.victim)
            return real(args, **kw)
        with mock.patch.object(gitrepo.subprocess, "run", side_effect=broker_wins_the_race):
            got = gitrepo.ensure_key(self.ctx, "shop")
        self.untouched()
        self.assertTrue(got["made"])
        for f, mode in ((k, 0o400), (k.with_suffix(".pub"), 0o644)):
            self.assertTrue(f.is_file() and not f.is_symlink(), f)
            self.assertEqual(f.stat().st_mode & 0o777, mode)
        self.assertTrue(got["public_key"].startswith("ssh-ed25519 "))

    def test_the_public_key_is_read_without_following_a_link(self):
        secret = self.t / "secret"
        secret.write_text("root:$6$hash:19000:0:99999:7:::\n")
        gitrepo.key_path(self.ctx, "shop").with_suffix(".pub").symlink_to(secret)
        self.assertIsNone(gitrepo.public_key(self.ctx, "shop"))


class TunnelToken(Dirs):
    def test_the_tunnels_token_is_never_written_through_a_link(self):
        d = self.t / "tunnel"
        d.mkdir()
        (d / "token.tmp").symlink_to(self.victim)
        domains._write_secret(d / "token", "eyJhIjoiYWNjb3VudCJ9")
        self.untouched()
        tok = d / "token"
        self.assertTrue(tok.is_file() and not tok.is_symlink())
        self.assertEqual(tok.stat().st_mode & 0o777, 0o400)
        self.assertEqual(tok.read_text(), "eyJhIjoiYWNjb3VudCJ9")


class Accounts(Dirs):
    def test_the_accounts_lock_is_never_opened_through_a_link(self):
        d = self.t / "users"
        d.mkdir()
        (d / ".users.json.lock").symlink_to(self.absent)
        with self.assertRaises(OSError):
            with users.edit(d / "users.json"):
                pass
        self.untouched()

    def test_the_accounts_still_save(self):
        d = self.t / "users"
        with users.edit(d / "users.json") as db:
            db["invites"]["x"] = {"exp": 2 ** 40}
        self.assertIn("x", users.load(d / "users.json")["invites"])


if __name__ == "__main__":
    unittest.main()
