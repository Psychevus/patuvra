"""install.sh --upgrade (host/upgrade.sh) against a throwaway repository: signed release tags, a stranger's tag,
the trusted-key file, the record of where an installation came from, and going back when health fails.
The platform itself is replaced by stubs (preflight, bootstrap, pctl, a front door); the real run is in
poc/install-test.sh. Run: python3 -m unittest discover -s tests/unit -v"""
import http.server
import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERMETIC = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}    # no signing defaults of the machine running this
TOOLS = all(shutil.which(t) for t in ("git", "ssh-keygen", "curl"))

PCTL = """#!/usr/bin/env python3
import json, os, sys
var = os.environ["PAAS_VAR"]
v = open(os.path.join(var, "installed-version")).read().strip() if os.path.exists(os.path.join(var, "installed-version")) else "0.0.0"
args = [a for a in sys.argv[1:] if a != "--json"]
if args == ["version"]:
    print(json.dumps({"version": v}) if "--json" in sys.argv else "pctl " + v)
elif args == ["status"]:
    broken = os.path.exists(os.path.join(var, "broken"))
    print(json.dumps({"apps": [] if broken else [{"app": "hello", "env": "production", "containers": [{"state": "running", "health": None}]}]}))
"""
BOOTSTRAP = r"""#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."
sed -n 's/^VERSION = "\([^"]*\)".*/\1/p' pctl/pctl.py > "$PAAS_VAR/installed-version"
if grep -q BREAK pctl/pctl.py; then touch "$PAAS_VAR/broken"; else rm -f "$PAAS_VAR/broken"; fi
if grep -q MIGRATE pctl/pctl.py; then echo "format = 2" >> "$PAAS_ETC/platform.toml"; echo new > "$PAAS_ETC/added"; fi
"""


class Front(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/__paas/health" else 404)
        self.end_headers()

    def log_message(self, *a):
        pass


@unittest.skipUnless(TOOLS and os.geteuid() == 0, "needs root, git, ssh-keygen and curl")
class Upgrade(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        self.etc, self.var, self.repo = t / "etc" / "paas", t / "var", t / "repo"
        self.etc.mkdir(parents=True); self.var.mkdir()
        (self.etc / "platform.toml").write_text("[platform]\n")
        self.pctl = t / "pctl"; self.pctl.write_text(PCTL); self.pctl.chmod(0o755)
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Front)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        for k in ("release", "stranger", "next"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", k, "-f", str(t / k)], check=True)
        (self.repo / "host").mkdir(parents=True); (self.repo / "pctl").mkdir()
        shutil.copy(ROOT / "host" / "upgrade.sh", self.repo / "host" / "upgrade.sh")
        (self.repo / "host" / "preflight.sh").write_text("#!/bin/sh\nexit 0\n")
        (self.repo / "host" / "bootstrap.sh").write_text(BOOTSTRAP)
        for f in ("preflight.sh", "bootstrap.sh", "upgrade.sh"):
            (self.repo / "host" / f).chmod(0o755)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "T"); self.git("config", "user.email", "t@example.invalid")
        self.git("config", "gpg.format", "ssh"); self.git("config", "gpg.ssh.program", "ssh-keygen")
        self.signers = f"release@test {self.pub('release')}\n"
        self.release("0.1.0", "release")
        self.release("0.2.0", "release", signers=self.signers + f"next@test {self.pub('next')}\n")   # adds a key
        self.release("0.3.0", "stranger")
        self.git("checkout", "-q", "v0.1.0")
        self.sh(str(self.repo / "host" / "bootstrap.sh"))                     # "installed" 0.1.0

    def tearDown(self):
        self.srv.shutdown(); self.srv.server_close()
        self.tmp.cleanup()

    def pub(self, k):
        return " ".join((Path(self.tmp.name) / f"{k}.pub").read_text().split()[:2])

    def git(self, *a):
        return subprocess.run(["git", "-C", str(self.repo), *a], check=True, capture_output=True, text=True,
                              env={**os.environ, **HERMETIC}).stdout.strip()

    def env(self, **kw):
        return {**os.environ, **HERMETIC, "PAAS_ETC": str(self.etc), "PAAS_VAR": str(self.var), "PAAS_PCTL": str(self.pctl),
                "PAAS_FRONT": f"http://127.0.0.1:{self.srv.server_address[1]}", "PAAS_UPGRADE_WAIT": "2", **kw}

    def sh(self, *a, **kw):
        return subprocess.run(list(a), env=self.env(**kw), capture_output=True, text=True, stdin=subprocess.DEVNULL)

    def release(self, version, key, signers=None, extra=""):
        (self.repo / "pctl" / "pctl.py").write_text(f'VERSION = "{version}"\n{extra}')
        (self.repo / "release-signers").write_text("# release keys\n" + (signers if signers is not None else self.signers))
        self.git("add", "-A"); self.git("commit", "-q", "-m", f"release {version}")
        self.git("-c", f"user.signingkey={Path(self.tmp.name) / key}", "tag", "-s", f"v{version}", "-m", version)

    def upgrade(self, *a, **kw):
        return self.sh("bash", str(self.repo / "host" / "upgrade.sh"), "--yes", *a, **kw)

    def trust(self):
        (self.etc / "release_signers").write_text(f"release@test {self.pub('release')}\n")

    def installed(self):
        return (self.var / "installed-version").read_text().strip()

    def test_nothing_is_installed_without_a_trusted_key(self):
        r = self.upgrade()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no release keys are trusted", r.stderr)
        (self.etc / "release_signers").write_text("# only a comment\n")
        self.assertIn("no release keys are trusted", self.upgrade().stderr)
        self.assertEqual(self.installed(), "0.1.0")

    def test_a_tag_by_another_key_is_refused_before_anything_changes(self):
        self.trust()
        r = self.upgrade("--to", "v0.3.0")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("does not verify", r.stderr)
        self.assertEqual((self.installed(), self.git("describe", "--tags")), ("0.1.0", "v0.1.0"))
        self.assertFalse((self.var / "upgrades").exists())

    def test_newest_trusted_release_with_a_record_a_snapshot_and_the_rotated_keys(self):
        self.trust()
        self.git("tag", "-d", "v0.3.0")                                  # the newest tag is the good one
        r = self.upgrade()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((self.installed(), self.git("describe", "--tags")), ("0.2.0", "v0.2.0"))
        rec = json.loads((self.var / "install.json").read_text())
        self.assertEqual((rec["release"], rec["version"], rec["checkout"]), ("v0.2.0", "0.2.0", str(self.repo)))
        self.assertEqual(len(list((self.var / "upgrades").glob("*.etc-paas.tgz"))), 1)
        self.assertIn("next@test", (self.etc / "release_signers").read_text())    # taken over from a verified release
        again = self.upgrade()
        self.assertEqual(again.returncode, 0)
        self.assertIn("Already at v0.2.0", again.stdout)

    def test_it_goes_back_when_the_platform_does_not_serve_afterwards(self):
        self.trust()
        self.release("0.4.0", "release", extra="BREAK = True\n")
        self.git("checkout", "-q", "v0.1.0")
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("not serving: hello/production", r.stdout)
        self.assertEqual((self.installed(), self.git("describe", "--tags")), ("0.1.0", "v0.1.0"))
        self.assertFalse((self.var / "broken").exists())
        self.assertNotIn("next@test", (self.etc / "release_signers").read_text())

    def test_going_back_puts_the_configuration_back_as_it_was(self):
        # the newer version rewrote platform.toml and added a file before it failed: the older one must not see them
        self.trust()
        (self.etc / "secret.key").write_text("k"); (self.etc / "secret.key").chmod(0o600)
        self.release("0.4.0", "release", extra="BREAK = True\nMIGRATE = True\n")
        self.git("checkout", "-q", "v0.1.0")
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("restored", r.stdout)
        self.assertEqual((self.etc / "platform.toml").read_text(), "[platform]\n")
        self.assertFalse((self.etc / "added").exists())
        self.assertEqual((self.etc / "secret.key").stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.installed(), "0.1.0")
        failed = list((self.var / "upgrades").glob("*.failed.tgz"))
        self.assertEqual(len(failed), 1)                               # what the failed version left, for a post-mortem
        names = subprocess.run(["tar", "-tzf", str(failed[0])], capture_output=True, text=True).stdout
        self.assertIn("paas/added", names)
        self.assertEqual([p.name for p in self.etc.parent.iterdir()], ["paas"])   # no staging directory left over

    def test_going_back_does_not_ask_the_older_preflight(self):
        # an older preflight that does not know the newer version's state (here: refuses once 0.4.0 ran)
        self.trust()
        (self.repo / "host" / "preflight.sh").write_text(
            '#!/bin/sh\ngrep -qx 0.4.0 "$PAAS_VAR/installed-version" && { echo "FAIL port 8080 in use"; exit 1; }\nexit 0\n')
        self.release("0.1.1", "release")
        self.sh(str(self.repo / "host" / "bootstrap.sh"))
        (self.repo / "host" / "preflight.sh").write_text("#!/bin/sh\nexit 0\n")
        self.release("0.4.0", "release", extra="BREAK = True\n")
        self.git("checkout", "-q", "v0.1.1")
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("back on", r.stdout)
        self.assertEqual(self.installed(), "0.1.1")

    def test_from_names_the_commit_to_go_back_to(self):
        # an installation from another tree: the checkout shows a newer commit than the one that runs
        self.trust()
        self.release("0.4.0", "release", extra="BREAK = True\n")
        self.git("checkout", "-q", "v0.2.0")
        self.assertIn("unknown commit", self.upgrade("--from", "nope", "--to", "v0.4.0").stderr)
        r = self.upgrade("--from", "v0.1.0", "--to", "v0.4.0")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual((self.installed(), self.git("describe", "--tags")), ("0.1.0", "v0.1.0"))

    def test_only_tags_unless_unsigned_and_only_a_clean_checkout(self):
        self.trust()
        main = self.git("rev-parse", "main")
        self.assertIn("is not a tag", self.upgrade("--to", main).stderr)
        r = self.upgrade("--to", "v0.3.0", "--unsigned")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("NOT verified", r.stdout)
        self.assertEqual(self.installed(), "0.3.0")
        (self.repo / "pctl" / "pctl.py").write_text('VERSION = "9"\n')
        self.assertIn("local changes", self.upgrade("--to", "v0.2.0").stderr)


if __name__ == "__main__":
    unittest.main()
