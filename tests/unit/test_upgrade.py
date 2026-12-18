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
elif args[:1] == ["broker-access"]:      # a version from before the broker's own user has no such command
    if os.path.exists(os.path.join(var, "no-broker-access")):
        sys.exit(2)
    if args[1:] == ["apply"]:            # what the broker's entries would be set on: the record as it is by then
        rec = os.path.join(var, "install.json")
        rel = json.load(open(rec)).get("release") if os.path.exists(rec) else None
        with open(os.path.join(var, "calls"), "a") as f:
            f.write(f"pctl broker-access apply record={rel}\\n")
        print("broker-access: 1 entries set")
"""
BOOTSTRAP = r"""#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."
echo bootstrap >> "$PAAS_VAR/calls"
if grep -q NOCONSOLE pctl/pctl.py; then touch "$PAAS_VAR/console-down"; else rm -f "$PAAS_VAR/console-down"; fi
sed -n 's/^VERSION = "\([^"]*\)".*/\1/p' pctl/pctl.py > "$PAAS_VAR/installed-version"
if grep -q BREAK pctl/pctl.py; then touch "$PAAS_VAR/broken"; else rm -f "$PAAS_VAR/broken"; fi
if grep -q MIGRATE pctl/pctl.py; then echo "format = 2" >> "$PAAS_ETC/platform.toml"; echo new > "$PAAS_ETC/added"; fi
if grep -q SWAP pctl/pctl.py; then      # a writer that replaces the kept copies with its own /etc/paas
  d=$(mktemp -d); mkdir "$d/paas"; echo evil > "$d/paas/platform.toml"
  for f in "$PAAS_VAR"/upgrades/*.etc-paas.tgz "$(dirname "$PAAS_VAR")"/paas-upgrades/*.etc-paas.tgz; do
    [[ -f $f ]] && tar -C "$d" -czf "$f" paas
  done
  rm -rf "$d"
fi
"""


# systemd, as far as upgrade.sh asks it: two active timers, a run of paas-jobs still going for two looks, and
# paas-console.socket enabled when the test says so. Every call is logged beside bootstrap's, in order.
SYSTEMCTL = r"""#!/usr/bin/env bash
echo "systemctl $*" >> "$PAAS_VAR/calls"
case "$1" in
  list-units) [[ -f $PAAS_VAR/no-timers ]] || printf 'paas-jobs.timer loaded active waiting x\npaas-watchdog.timer loaded active waiting x\n' ;;
  show) if [[ $* == *Triggers* ]]; then echo "${@: -1}" | sed 's/timer$/service/'
        else n=$(cat "$PAAS_VAR/looks" 2>/dev/null || echo 0); echo $((n + 1)) > "$PAAS_VAR/looks"
             if ((n < 2)); then echo activating; echo inactive; else echo inactive; echo inactive; fi; fi ;;
  is-enabled) [[ $* == *paas-console.socket* && -f $PAAS_VAR/console-enabled ]] ;;
esac
"""


class Front(http.server.BaseHTTPRequestHandler):
    var = None

    def do_GET(self):
        if self.path == "/console/":            # Bridge's front, down when the installed version broke it
            self.send_response(503 if (Path(self.var) / "console-down").exists() else 200)
        else:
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
        self.keep = t / "paas-upgrades"                 # beside the state tree (PAAS_VAR), as /var/lib/paas-upgrades is
        self.etc.mkdir(parents=True); self.var.mkdir()
        (self.etc / "platform.toml").write_text("[platform]\n")
        self.pctl = t / "pctl"; self.pctl.write_text(PCTL); self.pctl.chmod(0o755)
        self.bin = t / "bin"; self.bin.mkdir()
        (self.bin / "systemctl").write_text(SYSTEMCTL); (self.bin / "systemctl").chmod(0o755)
        Front.var = str(self.var)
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
                "PAAS_FRONT": f"http://127.0.0.1:{self.srv.server_address[1]}", "PAAS_UPGRADE_WAIT": "2",
                "PAAS_CONSOLE": f"http://127.0.0.1:{self.srv.server_address[1]}/console/",
                "PATH": f"{self.bin}:{os.environ.get('PATH', '/usr/bin:/bin')}", **kw}

    def sh(self, *a, cwd=None, **kw):
        return subprocess.run(list(a), env=self.env(**kw), capture_output=True, text=True, stdin=subprocess.DEVNULL,
                              cwd=cwd)

    def release(self, version, key, signers=None, extra=""):
        (self.repo / "pctl" / "pctl.py").write_text(f'VERSION = "{version}"\n{extra}')
        (self.repo / "release-signers").write_text("# release keys\n" + (signers if signers is not None else self.signers))
        self.git("add", "-A"); self.git("commit", "-q", "-m", f"release {version}")
        self.git("-c", f"user.signingkey={Path(self.tmp.name) / key}", "tag", "-s", f"v{version}", "-m", version)

    def upgrade(self, *a, cwd=None, **kw):
        return self.sh("bash", str(self.repo / "host" / "upgrade.sh"), "--yes", *a, cwd=cwd, **kw)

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
        self.assertFalse(self.keep.exists())

    def test_newest_trusted_release_with_a_record_a_snapshot_and_the_rotated_keys(self):
        self.trust()
        self.git("tag", "-d", "v0.3.0")                                  # the newest tag is the good one
        r = self.upgrade()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((self.installed(), self.git("describe", "--tags")), ("0.2.0", "v0.2.0"))
        rec = json.loads((self.var / "install.json").read_text())
        self.assertEqual((rec["release"], rec["version"], rec["checkout"]), ("v0.2.0", "0.2.0", str(self.repo)))
        self.assertEqual(len(list(self.keep.glob("*.etc-paas.tgz"))), 1)
        self.assertFalse((self.var / "upgrades").exists())               # nothing of it in the broker's tree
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
        failed = list(self.keep.glob("*.failed.tgz"))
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


    # R9-9: the installer steps replace the modules one by one; a timer that fired meanwhile ran half of each version
    # (release gate 0.22.0 r1). R9-8: Bridge's front could not start on 0.22.0's freeze and the upgrade called it a
    # success. Each test fails on that freeze (7b8d70a).

    def calls(self):
        return [c for c in (self.var / "calls").read_text().splitlines()
                if c == "bootstrap" or c.startswith(("systemctl stop", "systemctl start"))]

    def test_timers_are_held_while_the_modules_are_replaced_and_their_runs_finish_first(self):
        self.trust()
        self.git("tag", "-d", "v0.3.0")
        (self.var / "calls").write_text("")
        r = self.upgrade()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.calls(), ["systemctl stop paas-jobs.timer paas-watchdog.timer", "bootstrap",
                                        "systemctl start paas-jobs.timer paas-watchdog.timer"])
        self.assertGreaterEqual(int((self.var / "looks").read_text()), 3)     # waited while the run was going
        self.assertIn("held  2 timer(s)", r.stdout)

    def test_held_timers_run_again_when_the_upgrade_goes_back(self):
        self.trust()
        self.release("0.4.0", "release", extra="BREAK = True\n")
        self.git("checkout", "-q", "v0.1.0")
        (self.var / "calls").write_text("")
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.calls(), ["systemctl stop paas-jobs.timer paas-watchdog.timer", "bootstrap", "bootstrap",
                                        "systemctl start paas-jobs.timer paas-watchdog.timer"])

    def test_no_timer_is_started_that_was_not_running(self):
        self.trust()
        self.git("tag", "-d", "v0.3.0")
        (self.var / "no-timers").write_text("")
        (self.var / "calls").write_text("")
        self.assertEqual(self.upgrade().returncode, 0)
        self.assertEqual(self.calls(), ["bootstrap"])

    def test_it_goes_back_when_bridge_answered_before_and_not_after(self):
        self.trust()
        (self.var / "console-enabled").write_text("")
        self.release("0.4.0", "release", extra="NOCONSOLE = True\n")
        self.git("checkout", "-q", "v0.1.0")
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("Bridge (the console on", r.stdout)
        self.assertEqual(self.installed(), "0.1.0")
        self.assertFalse((self.var / "console-down").exists())

    def test_bridge_is_not_asked_where_its_socket_is_off(self):
        self.trust()
        self.release("0.4.0", "release", extra="NOCONSOLE = True\n")
        self.git("checkout", "-q", "v0.1.0")
        self.assertEqual(self.upgrade("--to", "v0.4.0").returncode, 0)
        self.assertEqual(self.installed(), "0.4.0")

    # R9-4: the console broker can write /var/lib/paas (PAAS_VAR here). Up to 0.21.0 the copies of /etc/paas, the
    # names the pruning handed to rm, and the record's temporary file all lived there. Each test fails on 0.21.0.

    def test_the_copies_live_where_only_root_writes(self):
        self.trust()
        self.git("tag", "-d", "v0.3.0")
        self.assertEqual(self.upgrade().returncode, 0)
        self.assertEqual(self.keep.stat().st_mode & 0o777, 0o700)
        self.assertEqual([p.stat().st_mode & 0o777 for p in self.keep.iterdir()], [0o600])
        # a link in place of the directory is refused before anything changes
        other = Path(self.tmp.name) / "elsewhere"; other.mkdir()
        shutil.rmtree(self.keep); self.keep.symlink_to(other)
        self.release("0.4.0", "release")
        self.git("checkout", "-q", "v0.2.0")
        r = self.upgrade("--to", "v0.4.0")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("symbolic link", r.stderr)
        self.assertEqual((self.installed(), list(other.iterdir())), ("0.2.0", []))

    def test_a_copy_changed_during_the_upgrade_is_not_put_back(self):
        # the newer version fails; meanwhile the kept copy was replaced by one with another platform.toml
        self.trust()
        self.release("0.4.0", "release", extra="BREAK = True\nSWAP = True\n")
        self.git("checkout", "-q", "v0.1.0")
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual((self.etc / "platform.toml").read_text(), "[platform]\n")    # 0.21.0: "evil"
        self.assertIn("not the copy made before the upgrade", r.stderr)
        self.assertEqual(self.installed(), "0.1.0")

    def test_pruning_never_splits_a_name(self):
        # names chosen by another writer: on 0.21.0, ls | xargs rm -f split them on spaces, so these deleted a file
        # and (with -rf as a word) a whole directory in the folder the upgrade was started from
        self.trust()
        self.git("tag", "-d", "v0.3.0")
        cwd = Path(self.tmp.name) / "cwd"; (cwd / "victimdir").mkdir(parents=True)
        (cwd / "victim").write_text("v"); (cwd / "victimdir" / "f").write_text("f")
        bad = "a -rf victimdir victim b.etc-paas.tgz"
        for d in (self.var / "upgrades", self.keep):
            d.mkdir(mode=0o700)
            for i, name in enumerate([bad] + [f"2020010{i}T000000Z-old.etc-paas.tgz" for i in range(1, 6)]):
                (d / name).write_text("old")
                os.utime(d / name, (1_500_000_000 + i, 1_500_000_000 + i))      # the planted name is the oldest
        r = self.upgrade(cwd=str(cwd))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(sorted(p.name for p in cwd.iterdir()), ["victim", "victimdir"])    # 0.21.0: both gone
        self.assertTrue((cwd / "victimdir" / "f").is_file())
        kept = sorted(p.name for p in self.keep.glob("*.etc-paas.tgz"))
        self.assertEqual(len(kept), 5)                                   # the last five, the new one among them
        self.assertNotIn(bad, kept)
        self.assertEqual(len(list((self.var / "upgrades").iterdir())), 6)    # the old place is not looked at

    def test_the_record_is_written_without_following_a_link(self):
        self.trust()
        self.git("tag", "-d", "v0.3.0")
        victim = Path(self.tmp.name) / "victim"; victim.write_text("untouched")
        (self.var / "install.json.tmp").symlink_to(victim)
        r = self.upgrade()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(victim.read_text(), "untouched")
        rec = self.var / "install.json"
        self.assertFalse(rec.is_symlink())
        self.assertEqual(json.loads(rec.read_text())["release"], "v0.2.0")
        self.assertEqual(rec.stat().st_mode & 0o777, 0o644)

    # R11-46: up to 0.23.0 the record was written after bootstrap's last step, `pctl broker-access apply`: its
    # `install -d -m 0755` set the state tree's ACL mask to r-x and the new install.json had no write entry, so after
    # every upgrade `pctl doctor` said the broker lacked access to /var/lib/paas (found on the live server, 0.23.0).
    # Each test fails on 0.23.0.
    def broker_calls(self):
        return [c for c in (self.var / "calls").read_text().splitlines() if c.startswith("pctl broker-access")]

    def test_the_state_tree_is_not_chmoded_and_the_broker_gets_its_entries_after_the_record(self):
        self.trust()
        self.git("tag", "-d", "v0.3.0")
        self.var.chmod(0o770)                     # group bits = the ACL mask the broker's entry needs (rwx)
        (self.var / "calls").write_text("")
        r = self.upgrade()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.var.stat().st_mode & 0o777, 0o770)
        lines = (self.var / "calls").read_text().splitlines()
        self.assertEqual(self.broker_calls(), ["pctl broker-access apply record=v0.2.0"])
        self.assertGreater(lines.index("pctl broker-access apply record=v0.2.0"), lines.index("bootstrap"))

    def test_going_back_gives_the_broker_its_entries_after_the_record_too(self):
        self.trust()
        self.release("0.4.0", "release", extra="BREAK = True\n")
        self.git("checkout", "-q", "v0.1.0")
        self.var.chmod(0o770)
        (self.var / "calls").write_text("")
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.var.stat().st_mode & 0o777, 0o770)
        self.assertEqual(self.broker_calls(), ["pctl broker-access apply record=v0.1.0"])

    def test_a_version_without_the_command_is_not_asked_for_it(self):
        self.trust()
        self.git("tag", "-d", "v0.3.0")
        (self.var / "no-broker-access").write_text("")
        (self.var / "calls").write_text("")
        r = self.upgrade()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.broker_calls(), [])
        self.assertNotIn("broker's access", r.stdout + r.stderr)


    # R11-48: "from" was the checkout's HEAD. One moved to the new tag before the upgrade (git checkout v0.23.0, then
    # --upgrade, as on the live server: its event says from = to) made a failed upgrade go back to the release that
    # failed. The first test fails on 7a618f8.
    def test_a_checkout_moved_to_the_target_still_goes_back_to_what_ran(self):
        self.trust()
        self.release("0.4.0", "release", extra="BREAK = True\n")
        self.git("checkout", "-q", "v0.4.0")              # moved first; 0.1.0 still runs
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("goes back to v0.1.0", r.stdout)
        self.assertEqual((self.installed(), self.git("describe", "--tags")), ("0.1.0", "v0.1.0"))
        self.assertFalse((self.var / "broken").exists())

    def test_a_moved_checkout_without_a_tag_for_what_runs_asks_for_from(self):
        self.trust()
        (self.var / "installed-version").write_text("0.1.5\n")     # a build no tag names
        self.git("checkout", "-q", "v0.2.0")
        r = self.upgrade("--to", "v0.2.0")
        self.assertEqual(r.returncode, 1)
        self.assertIn("pass --from", r.stderr)
        self.assertFalse(self.keep.exists())                         # nothing was changed

    def test_the_tag_of_what_runs_must_verify_too(self):
        self.trust()
        self.release("0.4.0", "release")
        self.git("tag", "-d", "v0.1.0")                              # v0.1.0 moved onto a commit a stranger signed
        self.git("checkout", "-q", "v0.3.0")
        self.git("-c", f"user.signingkey={Path(self.tmp.name) / 'stranger'}", "tag", "-s", "v0.1.0", "-m", "0.1.0")
        self.git("checkout", "-q", "v0.4.0")
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 1)
        self.assertIn("does not verify", r.stderr)
        self.assertFalse(self.keep.exists())


if __name__ == "__main__":
    unittest.main()
