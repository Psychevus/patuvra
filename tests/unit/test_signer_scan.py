"""Root's search for a signer's private key on this host, with homes other users write (R11-44).

pctl.signer_key_facts tells the doctor and readiness whether an allowed signer's private key is on this host (then
root here can sign desired state, and the signature check proves nothing), and tells root's own commits (automatic
deploys, launches, imports, settings) which key to sign with. Up to 0.24 it globbed every directory of KEY_SEARCH,
/home included, and read each *.pub by name, taking its second word for a key whenever a file of the same name
without .pub stood beside it. Measured on 42cd394 as root over a local user's home (no platform group;
/home/user/work/keysearch/probe.py, release/evidence/apex3/signer_scan-r11-44.txt):

  - a link leak.pub -> a root-only file had root read that file and keep its second word as a key in
    cache/signer-facts.json, in the state tree the console reads;
  - a file holding an allowed signer's public key (public: allowed_signers) beside any file made root report that
    signer's private key as on this host at the user's path: the doctor's "Desired state can be signed on this
    host", readiness's "Desired state is signed off this host" failing, and root's commits signing with the user's
    file (autodeploy._signer picked it);

Now each *.pub is a regular file reached from its search base without a link (safefs), holding a well-formed public
key, beside a regular file reached the same way; a key in a user's home is reported (private_key_on_host) but never
signed with (signing_key); a tree of more than KEY_SCAN_MAX entries is cut and the scan said to be partial, so the
console shows the check as unknown rather than "no key". The first four tests fail on 42cd394; the controls
after them pass on both.
"""
import base64
import importlib.util
import json
import os
import subprocess
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
sys.modules.setdefault("pctl", pctl)
spec.loader.exec_module(pctl)
import autodeploy  # noqa: E402


def keygen(path: Path, comment: str = "k") -> str:
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(path)], check=True)
    return path.with_suffix(".pub").read_text().split()[1]


@unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen")
class SignerScan(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.t = Path(self.tmp.name)
        conf = t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nmemory_budget = "1g"\n'
                        'domain = "poc.test"\n[policy]\nallowed_registries = ["127.0.0.1:5000/"]\nmax_memory = "512m"\n')
        os.environ["PAAS_DOCKER_DAEMON_JSON"] = str(t / "nodaemon.json")
        self.ctx = pctl.Ctx(conf)
        self.keys, self.homes = t / "keys", t / "home"
        self.keys.mkdir()
        (self.homes / "eve" / ".ssh").mkdir(parents=True)
        saved = (pctl.KEY_SEARCH, getattr(pctl, "USER_HOMES", None), getattr(pctl, "KEY_SCAN_MAX", None))
        pctl.KEY_SEARCH = (str(self.keys), str(self.homes))
        pctl.USER_HOMES = (str(self.homes),)
        self.addCleanup(self.restore, saved)
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(os.environ.pop, "PAAS_SANDBOXED", None)

    @staticmethod
    def restore(saved):
        pctl.KEY_SEARCH = saved[0]
        for name, v in (("USER_HOMES", saved[1]), ("KEY_SCAN_MAX", saved[2])):
            if v is None:
                with __import__("contextlib").suppress(AttributeError):
                    delattr(pctl, name)
            else:
                setattr(pctl, name, v)

    def cache(self) -> str:
        return (self.ctx.state / pctl.SIGNER_FACTS).read_text()

    def allow(self, *blobs: str) -> None:
        f = self.t / "allowed"
        f.write_text("".join(f'signer{i}@laptop namespaces="git" ssh-ed25519 {b}\n' for i, b in enumerate(blobs)))
        self.ctx.p["allowed_signers"] = str(f)

    def test_a_link_named_pub_in_a_home_is_not_followed(self):
        secret = self.t / "root-only.env"
        secret.write_text("FIRST=1 s3cr3t-second-word\nOTHER=2\n")
        os.chmod(secret, 0o600)
        (self.homes / "eve" / "leak.pub").symlink_to(secret)
        (self.homes / "eve" / "leak").write_text("")
        facts = pctl.signer_key_facts(self.ctx)
        self.assertNotIn("s3cr3t-second-word", self.cache())
        self.assertEqual(facts["keys"], {})

    def test_a_file_that_is_not_a_public_key_is_not_taken_for_one(self):
        (self.homes / "eve" / "notes.pub").write_text("meeting notes-from-monday\n")
        (self.homes / "eve" / "notes").write_text("")
        (self.homes / "eve" / "forged.pub").write_text("ssh-ed25519 " + base64.b64encode(b"\0\0\0\x07ssh-rsa" + b"x" * 32)
                                                       .decode() + "\n")
        (self.homes / "eve" / "forged").write_text("")
        self.assertEqual(pctl.signer_key_facts(self.ctx)["keys"], {})
        self.assertNotIn("notes-from-monday", self.cache())

    def test_a_signer_key_in_a_users_home_is_reported_but_never_signed_with(self):
        blob = keygen(self.t / "laptop", "signer@laptop")
        (self.homes / "eve" / ".ssh" / "id_signer.pub").write_text(f"ssh-ed25519 {blob} not-really\n")
        (self.homes / "eve" / ".ssh" / "id_signer").write_text("anything at all\n")
        self.allow(blob)
        s = pctl.gitops_status(self.ctx)["signers"][0]
        self.assertEqual(s["private_key_on_host"], str(self.homes / "eve" / ".ssh" / "id_signer"))
        self.assertIsNone(s.get("signing_key"))
        with self.assertRaises(autodeploy.AutodeployError):          # 42cd394: signs with eve's file
            autodeploy._signer(pctl, self.ctx)

    def test_a_tree_larger_than_the_limit_is_cut_and_the_scan_is_partial(self):
        pctl.KEY_SCAN_MAX = 50
        junk = self.homes / "eve" / "junk"
        junk.mkdir()
        for i in range(120):
            (junk / str(i)).write_text("")
        facts = pctl.signer_key_facts(self.ctx)
        self.assertEqual(facts["source"], "partial scan")
        self.assertFalse(json.loads(self.cache())["complete"])
        os.environ["PAAS_SANDBOXED"] = "1"                          # the console: an unfinished scan is not "no key"
        self.assertEqual(pctl.signer_key_facts(self.ctx)["source"], "unknown")

    # controls: what the scan is for still works
    def test_a_signer_key_in_roots_directory_is_found_and_signed_with(self):
        blob = keygen(self.keys / "state-signing", "host@test")
        self.allow(blob)
        s = pctl.gitops_status(self.ctx)["signers"][0]
        self.assertEqual(s["private_key_on_host"], str(self.keys / "state-signing"))
        self.assertEqual(autodeploy._signer(pctl, self.ctx), (str(self.keys / "state-signing"), "signer0@laptop"))
        self.assertTrue(json.loads(self.cache())["complete"])

    def test_root_s_key_wins_over_the_same_key_in_a_home(self):
        blob = keygen(self.keys / "state-signing", "host@test")
        (self.homes / "eve" / ".ssh" / "copy.pub").write_text(f"ssh-ed25519 {blob}\n")
        (self.homes / "eve" / ".ssh" / "copy").write_text("x")
        self.allow(blob)
        self.assertEqual(pctl.gitops_status(self.ctx)["signers"][0]["private_key_on_host"], str(self.keys / "state-signing"))
        self.assertEqual(autodeploy._signer(pctl, self.ctx)[0], str(self.keys / "state-signing"))

    def test_a_real_key_pair_in_a_home_is_reported(self):
        blob = keygen(self.homes / "eve" / ".ssh" / "id_ed25519", "eve@host")
        self.allow(blob)
        self.assertEqual(pctl.gitops_status(self.ctx)["signers"][0]["private_key_on_host"],
                         str(self.homes / "eve" / ".ssh" / "id_ed25519"))

    def test_a_fifo_named_pub_does_not_hold_the_scan(self):
        os.mkfifo(self.homes / "eve" / "pipe.pub")
        (self.homes / "eve" / "pipe").write_text("")
        t = time.monotonic()
        self.assertEqual(pctl.signer_key_facts(self.ctx)["keys"], {})
        self.assertLess(time.monotonic() - t, 5)

    def test_a_linked_directory_is_not_walked(self):
        elsewhere = self.t / "elsewhere"
        elsewhere.mkdir()
        keygen(elsewhere / "k")
        (self.homes / "eve" / "linked").symlink_to(elsewhere)
        self.assertEqual(pctl.signer_key_facts(self.ctx)["keys"], {})


if __name__ == "__main__":
    unittest.main()
