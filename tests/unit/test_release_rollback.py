"""B-INSTALL: a repository or mirror cannot take a server back to an older signed release (R11-16).

Every release tag is signed, so a mirror cannot hand out code nobody signed. It can still hand out the wrong signed
code: remove the newest tags, so "the newest release" is an older one, or move a tag name onto an older release's
signed tag object (git verifies the signature of the object, and the object says which tag it is, but nothing
compared the two). `install.sh --upgrade` and `get.sh` then installed the older release, with the bugs the newer one
fixed. Now a signed tag must name itself, the release must state the version its tag names, an upgrade never goes
to an older release than the one running and get.sh never installs one older than the release it comes from,
unless --allow-older says so. Each test here fails on the code before (e58697b). Run as root, like test_upgrade."""
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import test_upgrade as base

import asroot

ROOT = Path(__file__).resolve().parents[2]
TOOLS = all(shutil.which(t) for t in ("git", "ssh-keygen", "curl"))


@asroot.needed("installs releases as on a server")
@unittest.skipUnless(TOOLS, "needs git, ssh-keygen and curl")
class Upgrade(unittest.TestCase):
    """install.sh --upgrade, with test_upgrade's throwaway repository: v0.1.0 and v0.2.0 by the release key, v0.3.0
    by a stranger, 0.1.0 installed."""
    setUp, tearDown, pub, git, env, sh, release, upgrade, trust, installed = (
        base.Upgrade.setUp, base.Upgrade.tearDown, base.Upgrade.pub, base.Upgrade.git, base.Upgrade.env,
        base.Upgrade.sh, base.Upgrade.release, base.Upgrade.upgrade, base.Upgrade.trust, base.Upgrade.installed)

    def on_020(self):
        self.trust()
        r = self.upgrade("--to", "v0.2.0")
        self.assertEqual((r.returncode, self.installed()), (0, "0.2.0"), r.stdout + r.stderr)
        self.copies = sorted(p.name for p in self.keep.iterdir())

    def unchanged(self, r):
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((self.installed(), self.git("describe", "--tags")), ("0.2.0", "v0.2.0"))
        self.assertEqual(sorted(p.name for p in self.keep.iterdir()), self.copies)      # not even a copy was made

    def mirror(self):
        """an origin for the checkout, holding the same tags: what the server fetches from"""
        m = Path(self.tmp.name) / "mirror.git"
        subprocess.run(["git", "clone", "-q", "--bare", str(self.repo), str(m)], check=True, capture_output=True,
                       env={**os.environ, **base.HERMETIC})
        self.git("remote", "add", "origin", str(m))
        return m

    def test_an_older_release_only_on_purpose(self):
        self.on_020()
        r = self.upgrade("--to", "v0.1.0")
        self.unchanged(r)
        self.assertIn("is older than what runs now (0.2.0)", r.stderr)
        r = self.upgrade("--to", "v0.1.0", "--allow-older")
        self.assertEqual((r.returncode, self.installed()), (0, "0.1.0"), r.stdout + r.stderr)
        self.assertIn("--allow-older: going back from 0.2.0 to 0.1.0", r.stdout)

    def test_a_mirror_that_moves_the_newest_name_onto_an_older_signed_tag(self):
        self.on_020()
        m = self.mirror()
        old = subprocess.run(["git", "-C", str(m), "rev-parse", "refs/tags/v0.1.0"], check=True, capture_output=True,
                             text=True).stdout.strip()                       # the signed tag object of v0.1.0
        subprocess.run(["git", "-C", str(m), "update-ref", "refs/tags/v0.9.0", old], check=True)
        r = self.upgrade()                                                   # "the newest release" is v0.9.0
        self.unchanged(r)
        self.assertIn("v0.9.0 points at the signed tag of v0.1.0", r.stderr)
        r = self.upgrade("--allow-older")                                    # a moved name is never that release
        self.unchanged(r)
        self.assertIn("points at the signed tag of v0.1.0", r.stderr)

    def test_a_mirror_that_moves_a_known_name(self):
        # fetch --tags --force takes the moved name over: v0.2.0 itself now leads to 0.1.0's code
        self.on_020()
        m = self.mirror()
        old = subprocess.run(["git", "-C", str(m), "rev-parse", "refs/tags/v0.1.0"], check=True, capture_output=True,
                             text=True).stdout.strip()
        subprocess.run(["git", "-C", str(m), "update-ref", "refs/tags/v0.2.0", old], check=True)
        r = self.upgrade("--to", "v0.2.0")
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.installed(), "0.2.0")
        self.assertIn("v0.2.0 points at the signed tag of v0.1.0", r.stderr)

    def test_a_signed_tag_whose_release_states_another_version(self):
        # a maintainer's slip: the release key signed v0.5.0 on a tree that still says 0.1.0
        self.on_020()
        (self.repo / "pctl" / "pctl.py").write_text('VERSION = "0.1.0"\n# v0.5.0 by mistake\n')
        self.git("add", "-A"); self.git("commit", "-q", "-m", "not bumped")
        self.git("-c", f"user.signingkey={Path(self.tmp.name) / 'release'}", "tag", "-s", "v0.5.0", "-m", "0.5.0")
        self.git("checkout", "-q", "v0.2.0")
        r = self.upgrade("--to", "v0.5.0", "--allow-older")
        self.unchanged(r)
        self.assertIn("v0.5.0 holds version 0.1.0, not 0.5.0", r.stderr)

    def test_a_newer_release_and_the_same_one_still_go_through(self):
        self.on_020()
        self.release("0.4.0", "release")
        self.git("checkout", "-q", "v0.2.0")
        r = self.upgrade()                                                  # v0.4.0 (v0.3.0 is the stranger's)
        self.assertEqual((r.returncode, self.installed()), (0, "0.4.0"), r.stdout + r.stderr)
        self.assertNotIn("allow-older", r.stdout)
        self.assertIn("Already at v0.4.0", self.upgrade("--to", "v0.4.0").stdout)


INSTALL = """#!/bin/sh
sed -n 's/^VERSION = "\\([^"]*\\)".*/\\1/p' pctl/pctl.py > "$GET_OUT"
echo "$@" >> "$GET_OUT"
"""


@asroot.needed("installs releases as on a server")
@unittest.skipUnless(TOOLS, "needs git, ssh-keygen and curl")
class GetSh(unittest.TestCase):
    """get.sh against a mirror it reaches as https://mirror.invalid/patuvra (git maps the name to a local bare
    repository): v0.1.0 and v0.2.0 by the release key; this copy of get.sh comes from v0.2.0."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.t = Path(self.tmp.name)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "release", "-f", str(t / "release")],
                       check=True)
        self.src = t / "src"; (self.src / "pctl").mkdir(parents=True)
        (self.src / "install.sh").write_text(INSTALL); (self.src / "install.sh").chmod(0o755)
        self.run_git(self.src, "init", "-q", "-b", "main")
        for v in ("0.1.0", "0.2.0"):
            self.tag(v)
        self.mirror = t / "mirror.git"
        subprocess.run(["git", "clone", "-q", "--bare", str(self.src), str(self.mirror)], check=True,
                       capture_output=True, env=self.genv())
        self.gitconfig = t / "gitconfig"
        self.gitconfig.write_text(f'[url "file://{self.mirror}"]\n\tinsteadOf = https://mirror.invalid/patuvra\n'
                                  f'[protocol "file"]\n\tallow = always\n')
        pub = " ".join((t / "release.pub").read_text().split()[:2])
        text = (ROOT / "get.sh").read_text()
        text = re.sub(r"(<<'KEYS'\n).*?(^KEYS$)", lambda m: m.group(1) + f"patuvra-release {pub}\n" + m.group(2),
                      text, flags=re.M | re.S)
        text = re.sub(r'^  local REPO="[^"]*"', '  local REPO="https://mirror.invalid/patuvra"', text, flags=re.M)
        text = re.sub(r'^  local FLOOR="[^"]*"', '  local FLOOR="v0.2.0"', text, flags=re.M)
        self.have = t / "have"                             # what an installation leaves, by these names, not this machine's
        for path in ("/usr/local/sbin/pctl", "/etc/paas/platform.toml"):
            self.assertIn(path, text)
            text = text.replace(path, str(self.have / Path(path).name))
        self.get = t / "get.sh"; self.get.write_text(text)
        self.dir, self.out, self.env = t / "opt", t / "installed", {}

    def tearDown(self):
        self.tmp.cleanup()

    def genv(self, **kw):
        return {**os.environ, **base.HERMETIC, "GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@example.invalid", **kw}

    def run_git(self, where, *a):
        return subprocess.run(["git", "-C", str(where), *a], check=True, capture_output=True, text=True,
                              env=self.genv()).stdout.strip()

    def tag(self, version, on=None):
        (self.src / "pctl" / "pctl.py").write_text(f'VERSION = "{version}"\n')
        self.run_git(self.src, "add", "-A"); self.run_git(self.src, "commit", "-q", "-m", f"release {version}")
        self.run_git(self.src, "-c", "gpg.format=ssh", "-c", f"user.signingkey={self.t / 'release'}",
                     "tag", "-s", f"v{version}", "-m", version)

    def in_mirror(self, *a):
        return self.run_git(self.mirror, *a)

    def getsh(self, *a):
        r = subprocess.run(["bash", str(self.get), "--dir", str(self.dir), *a, "--domain", "example.invalid"],
                           capture_output=True, text=True, stdin=subprocess.DEVNULL,
                           env=self.genv(GIT_CONFIG_GLOBAL=str(self.gitconfig), GET_OUT=str(self.out), **self.env))
        got = self.out.read_text().split("\n")[0] if self.out.exists() else None
        return r, got

    def test_the_newest_release_with_the_options_passed_on(self):
        r, got = self.getsh()
        self.assertEqual((r.returncode, got), (0, "0.2.0"), r.stdout + r.stderr)
        self.assertIn("--domain example.invalid", self.out.read_text())
        self.assertIn("v0.2.0 is signed", r.stdout)

    def without_git(self, apt: str) -> dict:
        """A server that has no git yet, whose apt-get does this."""
        d = self.t / "bin"
        d.mkdir()
        for tool in (p for b in ("/usr/bin", "/bin") for p in Path(b).iterdir()):
            if tool.name not in ("git", "apt-get", "sleep") and not os.path.lexists(d / tool.name):
                (d / tool.name).symlink_to(tool)
        for name, text in (("apt-get", f'echo "$*" >> {self.t}/did\nn=$(grep -c "" {self.t}/did)\ngit() {{ ln -s {shutil.which("git")} {d}/git; }}\n{apt}\n'),
                           ("sleep", f'echo "sleep $*" >> {self.t}/slept\n')):
            (d / name).write_text("#!/bin/bash\n" + text)
            (d / name).chmod(0o755)
        return {"PATH": str(d)}

    def test_a_new_server_that_updates_itself_at_this_moment(self):
        """`curl ... | sudo bash` as the first thing on a new Debian: apt-get could not have its lock, nobody heard of it, and the answer was "could not
        clone" (R14-321)."""
        self.env = self.without_git('[ "$n" -gt 2 ] || { echo "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 812 (apt-get)" >&2; exit 100; }\n'
                                    '[ "$1" != install ] || git')
        r, got = self.getsh()
        self.assertEqual((r.returncode, got), (0, "0.2.0"), r.stdout + r.stderr)
        self.assertEqual(r.stdout.count("has the package manager: waiting for it"), 1, r.stdout)
        self.assertEqual((self.t / "did").read_text().splitlines(), ["update -qq"] * 3 + ["install -y -qq git ca-certificates"])
        self.assertEqual((self.t / "slept").read_text(), "sleep 10\n" * 2)

    def test_a_git_that_cannot_be_had(self):
        self.env = self.without_git('[ "$1" != install ] || { echo "E: Unable to locate package git" >&2; exit 100; }')
        r, got = self.getsh()
        self.assertEqual((r.returncode, got), (1, None), r.stdout + r.stderr)
        self.assertEqual(r.stderr, "get.sh: git could not be installed: E: Unable to locate package git\n")
        self.assertFalse((self.t / "slept").exists())

    def test_a_server_that_has_the_platform_is_upgraded(self):
        """UPG-14: until 0.25 the new release was installed over it, without an upgrade's checks and way back."""
        self.have.mkdir()
        (self.have / "platform.toml").write_text("")
        r, _got = self.getsh()                               # the settings alone (after an uninstall that kept the data)
        self.assertIn("--domain example.invalid", self.out.read_text())
        (self.have / "pctl").write_text("#!/bin/sh\n")
        (self.have / "pctl").chmod(0o755)
        for given, words in (((), "--upgrade --to v0.2.0"), (("--yes",), "--upgrade --to v0.2.0 --yes")):
            r, got = self.getsh(*given)
            self.assertEqual((r.returncode, got, self.out.read_text().split("\n")[1]), (0, "0.2.0", words), r.stdout + r.stderr)
            self.assertIn("The platform is installed here: upgrading it to v0.2.0", r.stdout)

    def test_a_mirror_without_the_newest_tag(self):
        self.in_mirror("tag", "-d", "v0.2.0")
        r, got = self.getsh()
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIsNone(got, "nothing may be installed")
        self.assertIn("v0.1.0 is older than v0.2.0", r.stderr)
        r, got = self.getsh("--allow-older")
        self.assertEqual((r.returncode, got), (0, "0.1.0"), r.stdout + r.stderr)
        self.assertIn("--allow-older: v0.1.0 is older than v0.2.0", r.stdout)

    def test_an_older_release_asked_for_by_name(self):
        r, got = self.getsh("--version", "v0.1.0")
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIsNone(got)
        self.assertIn("older than v0.2.0", r.stderr)

    def test_a_mirror_that_moves_a_newer_name_onto_an_older_signed_tag(self):
        old = self.in_mirror("rev-parse", "refs/tags/v0.1.0")
        self.in_mirror("update-ref", "refs/tags/v0.3.0", old)            # newer than the floor: only the name tells
        for extra in ((), ("--allow-older",)):
            r, got = self.getsh(*extra)
            self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIsNone(got, "nothing may be installed")
            self.assertIn("v0.3.0 points at the signed tag of v0.1.0", r.stderr)

    def test_a_signed_tag_whose_release_states_another_version(self):
        (self.src / "pctl" / "pctl.py").write_text('VERSION = "0.2.0"\n# 0.3.0 not bumped\n')
        self.run_git(self.src, "add", "-A"); self.run_git(self.src, "commit", "-q", "-m", "not bumped")
        self.run_git(self.src, "-c", "gpg.format=ssh", "-c", f"user.signingkey={self.t / 'release'}",
                     "tag", "-s", "v0.3.0", "-m", "0.3.0")
        self.run_git(self.src, "push", "-q", str(self.mirror), "refs/tags/v0.3.0")
        r, got = self.getsh()
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIsNone(got)
        self.assertIn("v0.3.0 holds version 0.2.0, not 0.3.0", r.stderr)


class Floor(unittest.TestCase):
    """get.sh's floor is the release it comes from: the version in pctl/pctl.py (the release gate checks it too)."""

    def test_the_floor_is_this_release(self):
        floor = re.search(r'^  local FLOOR="v([^"]*)"', (ROOT / "get.sh").read_text(), re.M)
        version = re.search(r'^VERSION = "([^"]*)"', (ROOT / "pctl" / "pctl.py").read_text(), re.M)
        self.assertIsNotNone(floor, 'get.sh: the line  local FLOOR="vX.Y.Z"  is missing')
        self.assertEqual(floor.group(1), version.group(1),
                         "get.sh's FLOOR must be the version this tree releases (pctl/pctl.py VERSION)")


if __name__ == "__main__":
    unittest.main()
