"""REL-KEYROTATE: the release keys' rotation and revocation, exercised on test releases (docs/release-keys.md).

A rotation takes two releases: N, signed with the old key, lists the old and the new key; N+1, signed with the new
key, gives the old one valid-before (its end); a later release removes it. Shown here end to end with throwaway keys:
a server learns the new key only from a release the old key signed, a release the retired key signed after its end
is refused, and so is anything a removed key signed; verify.sh accepts the files of a release by the new key and
refuses those of a removed key.

R11-17 (found here): verify.sh judged a key's valid-before at the time it ran, so after a rotation's first step no
release the old key had signed before its end verified against the current key list (OpenSSH 9.6: `ssh-keygen -Y
verify` with no verify-time). test_a_retired_key_still_verifies_what_it_signed_before_its_end fails on e58697b."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import test_upgrade as base

import asroot

ROOT = Path(__file__).resolve().parents[2]
TOOLS = all(shutil.which(t) for t in ("git", "ssh-keygen", "curl", "sha256sum"))
NOW_SIGNED = "2026-11-20T00:00:00Z"        # before the old key's end
END = "20270101"                            # the old key's valid-before in the rotation's second release
AFTER_END = "2027-06-01T00:00:00Z"


@asroot.needed("installs releases as on a server")
@unittest.skipUnless(TOOLS, "needs git, ssh-keygen and curl")
class Upgrade(unittest.TestCase):
    """install.sh --upgrade through a rotation: test_upgrade's repository (v0.1.0, v0.2.0 by the release key; v0.2.0
    adds the key "next"), the server trusting the release key alone and running 0.1.0."""
    setUp, tearDown, pub, git, env, sh, release, upgrade, trust, installed = (
        base.Upgrade.setUp, base.Upgrade.tearDown, base.Upgrade.pub, base.Upgrade.git, base.Upgrade.env,
        base.Upgrade.sh, base.Upgrade.release, base.Upgrade.upgrade, base.Upgrade.trust, base.Upgrade.installed)

    def tag(self, version, key, signers, date=None):
        (self.repo / "pctl" / "pctl.py").write_text(base.program(version))
        (self.repo / "release-signers").write_text("# release keys\n" + signers)
        self.git("add", "-A"); self.git("commit", "-q", "-m", f"release {version}")
        env = {**os.environ, **base.HERMETIC, **({"GIT_COMMITTER_DATE": date} if date else {})}
        subprocess.run(["git", "-C", str(self.repo), "-c", f"user.signingkey={Path(self.tmp.name) / key}", "tag", "-s",
                        f"v{version}", "-m", version], check=True, capture_output=True, env=env)

    def rotated(self):
        """the rotation's second release: signed by the new key, the old one with its end"""
        self.tag("0.4.0", "next", f'release@test valid-before="{END}" {self.pub("release")}\nnext@test {self.pub("next")}\n')

    def at(self, version):
        self.assertEqual(self.installed(), version)
        return (self.etc / "release_signers").read_text()

    def test_a_new_key_is_learnt_only_from_a_release_the_old_one_signed(self):
        self.trust()
        self.rotated()
        self.git("checkout", "-q", "v0.1.0")
        r = self.upgrade("--to", "v0.4.0")                         # skipping N: the new key is not trusted yet
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("does not verify", r.stderr)
        self.assertNotIn("next@test", self.at("0.1.0"))
        self.assertEqual(self.upgrade("--to", "v0.2.0").returncode, 0)   # N, by the old key, introduces the new one
        self.assertIn("next@test", self.at("0.2.0"))
        r = self.upgrade("--to", "v0.4.0")                         # N+1, by the new key
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f'valid-before="{END}"', self.at("0.4.0"))

    def test_a_retired_key_signs_nothing_dated_after_its_end(self):
        self.trust()
        self.rotated()
        self.git("checkout", "-q", "v0.1.0")
        for v in ("v0.2.0", "v0.4.0"):
            self.assertEqual(self.upgrade("--to", v).returncode, 0)
        self.tag("0.5.0", "release", (self.repo / "release-signers").read_text().split("\n", 1)[1], date=AFTER_END)
        self.git("checkout", "-q", "v0.4.0")
        r = self.upgrade("--to", "v0.5.0")
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("does not verify", r.stderr)
        self.at("0.4.0")
        self.tag("0.4.5", "release", (self.repo / "release-signers").read_text().split("\n", 1)[1], date=NOW_SIGNED)
        self.git("checkout", "-q", "v0.4.0")
        r = self.upgrade("--to", "v0.4.5")                         # the control: inside its term it still signs
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.at("0.4.5")

    def test_a_removed_key_signs_nothing(self):
        self.trust()
        self.rotated()
        self.tag("0.6.0", "next", f'next@test {self.pub("next")}\n')            # the release that removes the old key
        self.git("checkout", "-q", "v0.1.0")
        for v in ("v0.2.0", "v0.4.0", "v0.6.0"):
            self.assertEqual(self.upgrade("--to", v).returncode, 0, v)
        self.assertNotIn("release@test", self.at("0.6.0"))
        self.tag("0.7.0", "release", f'next@test {self.pub("next")}\n', date=NOW_SIGNED)   # dated inside its old term
        self.git("checkout", "-q", "v0.6.0")
        r = self.upgrade("--to", "v0.7.0")
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("does not verify", r.stderr)
        self.at("0.6.0")


@unittest.skipUnless(TOOLS, "needs git, ssh-keygen and sha256sum")
class Verify(unittest.TestCase):
    """tools/release/verify.sh on the files of test releases, made the way attest.py makes them (a provenance whose
    startedOn is the release commit's time, listed in SHA256SUMS) and signed with ssh-keygen -Y sign."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.t = Path(self.tmp.name)
        for k in ("old", "new"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", k, "-f", str(self.t / k)], check=True)

    def tearDown(self):
        self.tmp.cleanup()

    def pub(self, k):
        return " ".join((self.t / f"{k}.pub").read_text().split()[:2])

    def signers(self, text):
        f = self.t / f"signers-{abs(hash(text))}"
        f.write_text(text)
        return f

    def release(self, name, made, key):
        d = self.t / name
        d.mkdir()
        files = {f"patuvra-{name}.tar.gz": b"the release's archive\n",
                 f"patuvra-{name}.provenance.json": (json.dumps({"predicate": {"runDetails": {"metadata": {
                     "invocationId": name, "startedOn": made}}}}, indent=1) + "\n").encode()}
        for n, b in files.items():
            (d / n).write_bytes(b)
        sums = subprocess.run(["sha256sum", *sorted(files)], cwd=d, check=True, capture_output=True).stdout
        (d / "SHA256SUMS").write_bytes(sums)
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(self.t / key), "-n", "patuvra-release", str(d / "SHA256SUMS")],
                       check=True, capture_output=True)
        return d

    def verify(self, d, signers):
        return subprocess.run(["bash", str(ROOT / "tools" / "release" / "verify.sh"), str(d), str(signers)],
                              capture_output=True, text=True)

    def rotation(self):          # the key list of the rotation's second release
        return self.signers(f'patuvra-release valid-before="20261201" {self.pub("old")}\npatuvra-release {self.pub("new")}\n')

    def test_a_retired_key_still_verifies_what_it_signed_before_its_end(self):
        r = self.verify(self.release("0.1.0", "2026-11-20T00:00:00Z", "old"), self.rotation())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("valid when the release was made (20261120000000Z)", r.stdout)

    def test_a_retired_key_verifies_nothing_made_after_its_end(self):
        r = self.verify(self.release("0.3.0", "2026-12-10T00:00:00Z", "old"), self.rotation())
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("NOT signed", r.stderr)

    def test_the_new_key_verifies_once_listed(self):
        d = self.release("0.2.0", "2026-12-10T00:00:00Z", "new")
        self.assertNotEqual(self.verify(d, self.signers(f"patuvra-release {self.pub('old')}\n")).returncode, 0)
        r = self.verify(d, self.rotation())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.verify(d, self.signers(f"patuvra-release {self.pub('new')}\n")).returncode, 0)

    def test_a_removed_key_verifies_nothing(self):
        d = self.release("0.1.0", "2026-11-20T00:00:00Z", "old")
        r = self.verify(d, self.signers(f"patuvra-release {self.pub('new')}\n"))
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("NOT signed", r.stderr)

    def test_a_provenance_moved_back_in_time_does_not_verify(self):
        # the time comes from a file SHA256SUMS covers: changed, the checksums fail even if the signature passed
        d = self.release("0.3.0", "2026-12-10T00:00:00Z", "old")
        p = d / "patuvra-0.3.0.provenance.json"
        p.write_text(p.read_text().replace("2026-12-10", "2026-11-10"))
        r = self.verify(d, self.rotation())
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("verified", r.stdout.splitlines()[-1] if r.stdout else "")

    def test_a_provenance_not_in_the_checksums_gives_no_time(self):
        d = self.release("0.1.0", "2026-11-20T00:00:00Z", "old")
        (d / "patuvra-0.1.0.provenance.json").rename(d / "patuvra-0.1.0x.provenance.json")
        r = self.verify(d, self.rotation())
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)          # judged now: after the old key's end


if __name__ == "__main__":
    unittest.main()
