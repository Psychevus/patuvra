"""The doctor says when a newer release of the platform exists (CMP-3 of the reassessment of 0.25.0; pctl/newrelease.py).

Against a real repository on this disk, with tags signed and not signed: a signed newer tag is named with the command, one
the server's keys did not sign is not recommended, nothing is asked twice a day, and without a connection it is silent.
Run: python3 -m unittest discover -s tests/unit -v"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import newrelease  # noqa: E402
import pctl  # noqa: E402

DAY = 86400.0
T0 = 1_800_000_000.0


@unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen")
class NewestRelease(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="newest-"))
        self.addCleanup(shutil.rmtree, self.t, True)
        (self.t / "platform.toml").write_text(f"""[platform]
state_dir = "{self.t}/state"
run_dir = "{self.t}/run"
release_repository = "file://{self.t}/up"
""")
        self.ctx = pctl.Ctx(self.t / "platform.toml")
        (self.t / "state").mkdir()
        for name in ("owner", "other"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(self.t / name)], check=True)
        (self.t / "signers").write_text("release " + (self.t / "owner.pub").read_text())
        self.env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
                    "GIT_COMMITTER_EMAIL": "t@example.com"}
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.t / "up")], check=True, env=self.env)
        self.git("commit", "-q", "--allow-empty", "-m", "first")
        self.git("config", "uploadpack.allowFilter", "true")
        for x in (mock.patch.object(newrelease, "RECORD", self.t / "root" / "newest-release.json"),
                  mock.patch.object(newrelease, "SIGNERS", self.t / "signers"), mock.patch.object(pctl, "VERSION", "0.26.0")):
            x.start()
            self.addCleanup(x.stop)

    def git(self, *a):
        return subprocess.run(["git", "-C", str(self.t / "up"), *a], check=True, env=self.env, capture_output=True, text=True).stdout

    def tag(self, name, key="owner", message="release"):
        self.git("-c", "gpg.format=ssh", "-c", f"user.signingkey={self.t / key}", "tag", "-f", "-s", name, "-m", message) if key \
            else self.git("tag", "-f", name)

    def ask(self, at=T0):
        rec = newrelease.look(pctl, self.ctx, at)
        self.assertFalse(rec.get("error"), rec)
        return newrelease.findings(pctl, self.ctx, at)

    def test_a_signed_newer_release_is_named_with_its_command(self):
        for t in ("v0.9.0", "v0.26.0"):
            self.tag(t)
        self.git("tag", "nightly")
        self.git("tag", "v9.0.0-rc1")
        self.assertEqual(self.ask(), [])                                        # what runs is the newest
        self.tag("v0.27.0")
        self.tag("v0.100.1")                                                    # numbers, not text
        (f,) = self.ask(T0 + DAY)
        self.assertEqual((f["severity"], f["subject"]), ("low", "newer-release"))
        self.assertIn("v0.100.1", f["title"])
        self.assertEqual(f["actions"][0]["command"], "sudo ./install.sh --upgrade --to v0.100.1")
        self.assertIn("signed by a release key this server trusts", f["observations"])
        self.assertFalse([x for x in Path(tempfile.gettempdir()).glob("newest-release-*")])

    def test_a_tag_the_keys_did_not_sign_is_never_recommended(self):
        for key in ("other", None):
            with self.subTest(key=key):
                self.tag("v0.27.0", key)
                (f,) = self.ask(T0 + (DAY if key is None else 0))
                self.assertEqual(f["severity"], "medium")
                self.assertIn("did not sign", f["title"])
                self.assertNotIn("--upgrade --to", str(f["actions"]))

    def test_a_security_release_reaches_the_owner(self):
        self.tag("v0.27.0", message="release\n\nSecurity: the console broker could read another app's log")
        (f,) = self.ask()
        self.assertEqual(f["severity"], "high")                                 # high is what notify sends
        self.assertIn("Security: the console broker could read another app's log", f["observations"])
        self.tag("v0.27.0", "other", "Security: install this one")              # the word counts only in a signed tag
        (f,) = self.ask(T0 + DAY)
        self.assertEqual(f["severity"], "medium")
        self.assertNotIn("install this one", str(f))

    def test_without_release_keys_it_says_that_nothing_was_checked(self):
        (self.t / "signers").unlink()
        self.tag("v0.27.0", None)
        (f,) = self.ask()
        self.assertIn("not verified", str(f["observations"]))

    def test_offline_it_is_silent_keeps_the_last_answer_and_asks_once_a_day(self):
        self.tag("v0.27.0")
        self.assertEqual(len(self.ask()), 1)
        shutil.move(self.t / "up", self.t / "gone")
        with mock.patch.object(pctl, "git", side_effect=AssertionError("asked again within a day")):
            newrelease.look(pctl, self.ctx, T0 + 3600)
        rec = newrelease.look(pctl, self.ctx, T0 + DAY)
        self.assertTrue(rec["error"])
        self.assertEqual(len(newrelease.findings(pctl, self.ctx, T0 + DAY)), 1)            # the last answer still holds
        (f,) = newrelease.findings(pctl, self.ctx, T0 + 40 * DAY)
        self.assertEqual(f["severity"], "info")
        self.assertIn("release_check = false", str(f["actions"]))

    def test_a_server_that_never_got_an_answer_is_silent_for_a_month(self):
        shutil.rmtree(self.t / "up")
        newrelease.look(pctl, self.ctx, T0)
        self.assertEqual(newrelease.findings(pctl, self.ctx, T0 + 29 * DAY), [])
        newrelease.look(pctl, self.ctx, T0 + 31 * DAY)
        self.assertEqual(len(newrelease.findings(pctl, self.ctx, T0 + 31 * DAY)), 1)

    def test_off_means_no_question_and_no_finding(self):
        self.tag("v0.27.0")
        self.assertEqual(len(self.ask()), 1)
        self.ctx.p["release_check"] = False
        with mock.patch.object(pctl, "git", side_effect=AssertionError("asked")):
            self.assertEqual(newrelease.look(pctl, self.ctx, T0 + 9 * DAY), {})
        self.assertEqual(newrelease.findings(pctl, self.ctx, T0), [])

    def test_an_answer_of_another_repository_does_not_count(self):
        self.tag("v0.27.0")
        self.ask()
        self.ctx.p["release_repository"] = "file:///elsewhere"
        self.assertEqual(newrelease.findings(pctl, self.ctx, T0), [])
        self.ctx.p["release_repository"] = "--upload-pack=touch /tmp/x"
        self.assertIn("no address git can ask", newrelease.look(pctl, self.ctx, T0)["error"])

    def test_root_never_reads_the_copy_made_for_bridge(self):
        self.tag("v0.27.0")
        self.ask()
        copy = self.t / "state" / newrelease.COPY
        d = json.loads(copy.read_text())
        copy.write_text(json.dumps({**d, "tag": "v0.99.0"}))
        self.assertIn("v0.27.0", newrelease.findings(pctl, self.ctx, T0)[0]["title"])
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}):
            self.assertIn("v0.99.0", newrelease.findings(pctl, self.ctx, T0)[0]["title"])
            self.assertEqual(newrelease.look(pctl, self.ctx, T0 + DAY), {})     # the broker asks nobody


if __name__ == "__main__":
    unittest.main()
