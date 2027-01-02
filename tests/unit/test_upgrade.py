"""install.sh --upgrade (host/upgrade.sh) against a throwaway repository: signed release tags, a stranger's tag,
the trusted-key file, the record of where an installation came from, and going back when health fails.
The platform itself is replaced by stubs (preflight, bootstrap, pctl, a front door); the real run is in
poc/install-test.sh. Run: python3 -m unittest discover -s tests/unit -v"""
import fcntl
import http.server
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

import asroot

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
[[ ! -f $PAAS_VAR/slow ]] || sleep 2
for u in host/systemd/paas-*; do [[ ! -f $u ]] || cp "$u" "$PAAS_UNITS/"; done
if grep -q NEWTOOL pctl/pctl.py; then echo "restic of the new release" > "$PAAS_BIN/restic"; fi
v=$(sed -n 's/^VERSION = "\([^"]*\)".*/\1/p' pctl/pctl.py)
if [[ -f $PAAS_VAR/fails-on && $(cat "$PAAS_VAR/fails-on") == "$v" ]]; then echo "the installer of $v fails"; exit 1; fi
if [[ ! -f $PAAS_VAR/writes-nothing ]]; then           # the module beside the command, as in /usr/local/lib/<id>
  cp pctl/*.py "$(dirname "$PAAS_PCTL")/"; echo "$v" > "$PAAS_VAR/installed-version"
fi
if grep -q BREAK pctl/pctl.py; then touch "$PAAS_VAR/broken"; else rm -f "$PAAS_VAR/broken"; fi
if grep -q MIGRATE pctl/pctl.py; then echo "format = 2" >> "$PAAS_ETC/platform.toml"; echo new > "$PAAS_ETC/added"; fi
if grep -q SWAP pctl/pctl.py; then      # a writer that replaces the kept copies with its own /etc/paas
  d=$(mktemp -d); mkdir "$d/paas"; echo evil > "$d/paas/platform.toml"
  for f in "$PAAS_VAR"/upgrades/*.etc-paas.tgz "$(dirname "$PAAS_VAR")"/paas-upgrades/*.etc-paas.tgz; do
    [[ -f $f ]] && tar -C "$d" -czf "$f" paas
  done
  rm -rf "$d"
fi
if [[ -f host/files/docker-daemon.json ]]; then      # Docker's settings as each release writes them: up to 0.26 its own file, whole
  if [[ -f pctl/dockerconf.py ]]; then python3 -I pctl/dockerconf.py merge host/files/docker-daemon.json "$PAAS_DOCKER_DAEMON" > "$PAAS_VAR/daemon.new"
  else cp host/files/docker-daemon.json "$PAAS_VAR/daemon.new"; fi
  cmp -s "$PAAS_VAR/daemon.new" "$PAAS_DOCKER_DAEMON" || { cp "$PAAS_VAR/daemon.new" "$PAAS_DOCKER_DAEMON"; echo "docker restarted" >> "$PAAS_VAR/calls"; }
fi
"""


# systemd, as far as upgrade.sh asks it: two timers, enabled and active until they are stopped, a run of paas-jobs still
# going for two looks, and paas-console.socket enabled when the test says so. Every call is logged beside bootstrap's.
SYSTEMCTL = r"""#!/usr/bin/env bash
echo "systemctl $*" >> "$PAAS_VAR/calls"
case "$1" in
  stop) [[ $* != *.timer* ]] || touch "$PAAS_VAR/timers-off" ;;
  start) [[ $* != *.timer* ]] || rm -f "$PAAS_VAR/timers-off" ;;
  is-active) [[ $* != *.timer* || ! -f $PAAS_VAR/timers-off ]] ;;
  disable) for u; do :; done; [[ $* != *--now* ]] || echo "stopped $u" >> "$PAAS_VAR/calls" ;;
  list-unit-files) [[ -f $PAAS_VAR/no-timers ]] || printf 'paas-jobs.timer enabled enabled\npaas-watchdog.timer enabled enabled\n' ;;
  list-units) [[ -f $PAAS_VAR/no-timers || -f $PAAS_VAR/timers-off ]] || printf 'paas-jobs.timer loaded active waiting x\npaas-watchdog.timer loaded active waiting x\n'
    [[ ! -f $PAAS_VAR/by-hand || -f $PAAS_VAR/timers-off ]] || printf 'paas-vault.timer loaded active waiting x\n' ;;
  show) if [[ $* == *Triggers* ]]; then echo "${@: -1}" | sed 's/timer$/service/'
        elif [[ $* == *LoadState* ]]; then echo loaded
        else n=$(cat "$PAAS_VAR/looks" 2>/dev/null || echo 0); echo $((n + 1)) > "$PAAS_VAR/looks"
             if ((n < 2)) || [[ -f $PAAS_VAR/never-ends && $* == *jobs* ]]; then echo activating; else echo inactive; fi; fi ;;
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


def program(version: str, extra: str = "") -> str:
    """A release's pctl.py as these tests need it: it says its version, which the upgrade asks before it changes anything."""
    return (f'VERSION = "{version}"\nimport json, sys\nif "version" in sys.argv: print(json.dumps({{"version": VERSION}}))\n' + extra)


@asroot.needed("installs releases as on a server")
@unittest.skipUnless(TOOLS, "needs git, ssh-keygen and curl")
class Upgrade(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        self.etc, self.var, self.repo = t / "etc" / "paas", t / "var", t / "repo"
        self.keep = t / "paas-upgrades"                 # beside the state tree (PAAS_VAR), as /var/lib/paas-upgrades is
        self.etc.mkdir(parents=True); self.var.mkdir()
        (self.etc / "platform.toml").write_text("[platform]\n")
        (self.var / "apps" / "hello" / "production").mkdir(parents=True)
        (self.var / "apps" / "hello" / "production" / "active.json").write_text("{}")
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
        self.lib, self.units, self.tools = t / "lib", t / "units", t / "tools"
        for d in (self.units, self.tools, t / "run"):
            d.mkdir()
        shutil.copy(ROOT / "host" / "releases.sh", self.repo / "host" / "releases.sh")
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
                "PAAS_CONSOLE": f"http://127.0.0.1:{self.srv.server_address[1]}/console/", "PAAS_UPGRADE_NO_UNIT": "1",
                "PAAS_LIB": str(self.lib), "PAAS_UNITS": str(self.units), "PAAS_BIN": str(self.tools), "PAAS_SBIN": str(self.bin),
                "PAAS_DOCKER_DAEMON": f"{self.tmp.name}/daemon.json",
                "PAAS_SHARE": f"{self.tmp.name}/share", "PAAS_RUN": f"{self.tmp.name}/run", "PAAS_BROKER_SOCKET": f"{self.tmp.name}/no.sock",
                "PATH": f"{self.bin}:{os.environ.get('PATH', '/usr/bin:/bin')}", **kw}

    def sh(self, *a, cwd=None, **kw):
        return subprocess.run(list(a), env=self.env(**kw), capture_output=True, text=True, stdin=subprocess.DEVNULL,
                              cwd=cwd)

    def release(self, version, key, signers=None, extra="", new=None):
        (self.repo / "pctl" / "pctl.py").write_text(program(version, extra))
        if new:
            (self.repo / new).write_text('"""new"""\n')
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

    def test_what_the_owner_has_in_dockers_settings_stays_on_the_way_there_and_back(self):
        """`data-root` on a larger disk. A release up to 0.26 writes its own /etc/docker/daemon.json over it: Docker began with an empty
        directory, every app and database was away, and going back did not bring them back (R14-309)."""
        self.trust()
        daemon, files = Path(self.tmp.name) / "daemon.json", self.repo / "host" / "files"
        files.mkdir()
        (files / "docker-daemon.json").write_text('{"icc": false}\n')
        self.release("0.1.1", "release")                                      # as they were: no dockerconf.py
        self.sh(str(self.repo / "host" / "bootstrap.sh"))
        self.assertEqual(json.loads(daemon.read_text()), {"icc": False})
        own = '{"icc": false, "data-root": "/mnt/big"}'
        daemon.write_text(own)
        shutil.copy(ROOT / "pctl" / "dockerconf.py", self.repo / "pctl" / "dockerconf.py")
        self.release("0.4.0", "release", extra="BREAK = True\n")
        self.release("0.4.1", "release")
        self.git("checkout", "-q", "v0.1.1")
        (self.var / "calls").write_text("")
        for to, rc, runs in (("v0.4.0", 1, "0.1.1"), ("v0.4.1", 0, "0.4.1")):
            with self.subTest(to):
                r = self.upgrade("--to", to)
                self.assertEqual((r.returncode, self.installed()), (rc, runs), r.stdout + r.stderr)
                self.assertEqual(daemon.read_text(), own)
        r = self.upgrade("--rollback")                                        # to a release that knows nothing of it, by the newer one's script
        self.assertEqual((r.returncode, self.installed(), daemon.read_text()), (0, "0.1.1", own), r.stdout + r.stderr)
        self.assertNotIn("docker restarted", (self.var / "calls").read_text())
        self.assertEqual(self.git("status", "--porcelain"), "")                # and its own file is as it was
        self.assertEqual([x.name for x in self.keep.glob(".d*")], [])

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
                if c == "bootstrap" or c.startswith(("systemctl stop", "systemctl start")) and "broker" not in c]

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
        self.assertEqual({p.name.split(".", 1)[1]: p.stat().st_mode & 0o777 for p in self.keep.iterdir()},
                         {"etc-paas.tgz": 0o600, "log": 0o600, "json": 0o600})         # previous.json: where it came from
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
        self.assertIn("not the copy made before the upgrade", r.stdout)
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

    # An upgrade that was cut off (0.26; UPG-02, UPG-03 and UPG-04 of the reassessment of 0.25.0): the same command run
    # again stopped without a word where pctl was broken, said "Upgraded" with every timer off, and took the release
    # that failed for the one to go back to. Every test below fails on 0.25.0.

    def journal(self):
        f = self.keep / "unfinished.json"
        return json.loads(f.read_text()) if f.exists() else None

    def cut(self, place, version="0.4.0", extra="", new=None):
        """An upgrade to `version` that is killed at `place`; the timers it held stay stopped."""
        self.trust()
        self.release(version, "release", extra=extra, new=new)
        self.git("checkout", "-q", "v0.1.0")
        r = self.upgrade("--to", f"v{version}", PAAS_UPGRADE_FAULT=f"kill-at-{place}")
        self.assertIn(f"simulated power cut at: {place}", r.stdout)
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue((self.var / "timers-off").exists())
        self.assertEqual(self.journal()["from_version"], "0.1.0")
        self.assertEqual((self.keep / "unfinished.json").stat().st_mode & 0o777, 0o600)

    def test_a_second_try_goes_back_to_what_ran_before_the_first(self):
        for place in ("checked-out", "installed"):
            with self.subTest(place):
                self.cut(place, extra="BREAK = True\nMIGRATE = True\n")
                r = self.upgrade("--to", "v0.4.0")
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                if place == "installed":                                 # before that, pctl itself still says 0.1.0
                    self.assertIn("did not finish; what ran before it is 0.1.0", r.stdout)
                self.assertIn("back on 0.1.0", r.stdout)
                self.assertEqual((self.installed(), self.git("describe", "--tags")), ("0.1.0", "v0.1.0"))
                self.assertEqual((self.etc / "platform.toml").read_text(), "[platform]\n")   # from before the first try
                self.assertFalse((self.var / "timers-off").exists())
                self.assertIsNone(self.journal())
                self.git("tag", "-d", "v0.4.0")

    def test_a_second_try_within_the_same_second_leaves_the_first_ones_copy_alone(self):
        """The copy of /etc/paas is named after the second it was made in. The second try wrote its own over the first one's, the only
        copy from before the upgrade, and going back left the newer release's settings (a fast machine, or a clock set back)."""
        (self.bin / "date").write_text('#!/bin/sh\n[ "$*" != "-u +%Y%m%dT%H%M%SZ" ] || { echo 20261224T000000Z; exit 0; }\nexec /usr/bin/date "$@"\n')
        (self.bin / "date").chmod(0o755)
        self.cut("installed", extra="BREAK = True\nMIGRATE = True\n")
        first = Path(self.journal()["copy"])
        was = first.read_bytes()
        r = self.upgrade("--to", "v0.4.0")
        self.assertIn("back on 0.1.0", r.stdout, r.stderr)
        self.assertEqual((self.etc / "platform.toml").read_text(), "[platform]\n")
        self.assertEqual((first.read_bytes() == was, len(list(self.keep.glob("*.etc-paas.tgz"))), len(list(self.keep.glob("2*.log")))), (True, 2, 2))

    def test_a_second_try_that_works_leaves_every_timer_running(self):
        self.cut("installed")
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.installed(), "0.4.0")
        self.assertEqual(self.calls()[-1], "systemctl start paas-jobs.timer paas-watchdog.timer")
        self.assertFalse((self.var / "timers-off").exists())
        self.assertIsNone(self.journal())
        self.assertIn("Already at v0.4.0", self.upgrade("--to", "v0.4.0").stdout)

    def test_a_timer_that_ran_without_being_enabled_runs_again_after_the_second_try(self):
        (self.var / "by-hand").write_text("")                             # only the first try's journal knows of it
        self.cut("installed")
        self.assertEqual(self.upgrade("--to", "v0.4.0").returncode, 0)
        self.assertEqual(self.calls()[-1], "systemctl start paas-jobs.timer paas-vault.timer paas-watchdog.timer")

    def test_timers_an_older_script_left_off_start_again(self):
        # 0.25's script kept no journal: enabled and not running is all there is to see
        self.trust()
        self.git("tag", "-d", "v0.3.0")
        (self.var / "timers-off").write_text("")
        self.assertEqual(self.upgrade().returncode, 0)
        self.assertFalse((self.var / "timers-off").exists())

    def test_it_repairs_an_installation_whose_pctl_does_not_run(self):
        self.cut("installed", extra="BREAK = True\n")
        self.pctl.write_text("#!/bin/sh\nexit 1\n")                      # half replaced: no command works
        r = self.upgrade("--to", "v0.4.0")
        self.assertIn("did not finish", r.stdout)
        self.assertIn("Going back", r.stdout)                             # it got to the end, with a reason
        self.assertIn("pctl says", r.stdout)
        self.pctl.write_text(PCTL)
        r = self.upgrade("--to", "v0.2.0")                                # and another release is one more try
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.installed(), "0.2.0")

    def test_an_installation_that_lost_its_pctl_is_not_taken_for_none(self):
        self.cut("installed")
        self.pctl.unlink()                                                # what 0.25's bootstrap could leave on a full disk
        r = self.upgrade("--to", "v0.4.0")
        self.assertNotIn("nothing is installed here yet", r.stderr)
        self.assertIn("did not finish; what ran before it is 0.1.0", r.stdout)

    def test_docker_says_what_serves_when_pctl_cannot(self):
        self.trust()
        self.git("tag", "-d", "v0.3.0")
        (self.bin / "docker").write_text("#!/bin/sh\nprintf 'hello/production\\tUp 2 hours (healthy)\\nblog/staging\\t"
                                         "Up 2 hours (healthy)\\nblog/staging\\tUp 1 minute (unhealthy)\\n'\n")
        (self.bin / "docker").chmod(0o755)
        self.pctl.write_text("#!/bin/sh\nexit 1\n")
        r = self.upgrade("--to", "v0.2.0")
        self.assertIn("1 app environment(s) serving", r.stdout)

    def test_a_try_killed_while_it_went_back_is_finished_by_the_next(self):
        self.cut("going-back", extra="BREAK = True\nMIGRATE = True\n")
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual((self.installed(), self.git("describe", "--tags")), ("0.1.0", "v0.1.0"))
        self.assertEqual((self.etc / "platform.toml").read_text(), "[platform]\n")

    def test_a_reinstall_by_hand_settles_it(self):
        self.cut("installed")
        self.git("checkout", "-q", "v0.1.0")
        self.sh(str(self.repo / "host" / "bootstrap.sh"))                 # docs/upgrade.md, Recovering
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("did not finish", r.stdout)

    # Nobody has to run anything: the unit the upgrade arms takes a cut-off one up at the next boot, or at once when the
    # process was killed (UPG-01). Every test from here to the end of the class fails on 0.25.0.
    def resume(self):
        script = self.journal()["script"]
        self.assertTrue(script.startswith(str(self.keep) + "/run-"), script)          # root's own copy, not /tmp's
        unit = (self.units / "paas-upgrade-resume.service").read_text()
        self.assertIn(f"ExecStart=/bin/bash {script}/upgrade.sh --resume", unit)
        self.assertIn(f"ConditionPathExists={self.keep}/unfinished.json", unit)
        return self.sh("bash", f"{script}/upgrade.sh", "--resume")

    def quiet(self):
        """Nothing is left of an upgrade that ended, whichever way."""
        self.assertIsNone(self.journal())
        self.assertFalse((self.var / "timers-off").exists())
        self.assertFalse((self.units / "paas-upgrade-resume.service").exists())
        self.assertEqual([p.name for p in self.keep.iterdir() if p.is_dir()], [])

    def test_from_a_checkout_of_the_owner_s_own(self):
        """`git clone`, `sudo ./install.sh`: git reads nothing for root in somebody else's checkout, unless sudo says whose it is. The unit an upgrade goes on
        in and the one that takes it up are told of no sudo: "v0.27.0 does not say where it is installed: nothing was changed" (R14-368)."""
        self.trust()
        for f in (self.repo, *self.repo.rglob("*")):
            os.chown(f, 65534, 65534, follow_symlinks=False)
        with self.assertRaises(subprocess.CalledProcessError):
            self.git("describe", "--tags")
        none = {"SUDO_UID": "", "SUDO_USER": ""}
        r = self.upgrade("--to", "v0.2.0", PAAS_UPGRADE_FAULT="kill-at-checked-out", **none)
        self.assertIn("simulated power cut at: checked-out", r.stdout, r.stderr)
        r = self.resume()
        self.assertEqual((r.returncode, self.installed()), (0, "0.1.0"), r.stdout + r.stderr)
        self.quiet()
        r = self.upgrade("--to", "v0.2.0", **none)
        self.assertEqual((r.returncode, self.installed()), (0, "0.2.0"), r.stdout + r.stderr)
        self.assertEqual(json.loads((self.var / "install.json").read_text())["release"], "v0.2.0")

    def test_one_killed_on_its_last_steps_leaves_its_timers_running(self):
        """R14-60: the record went first and the timers came last. Killed in between, a finished upgrade left a server
        without watchdog, backups and jobs until its next boot, and nothing was there to take it up."""
        for place, extra, back in (("settling", "", False), ("settling", "BREAK = True\nMIGRATE = True\n", True)):
            with self.subTest(back=back):
                self.trust()
                self.release("0.4.0", "release", extra=extra)
                self.git("checkout", "-q", "v0.1.0")
                r = self.upgrade("--to", "v0.4.0", PAAS_UPGRADE_FAULT=f"kill-at-{place}")
                self.assertIn(f"simulated power cut at: {place}", r.stdout)
                self.assertFalse((self.var / "timers-off").exists())
                self.assertEqual(self.journal()["from_version"], "0.1.0")
                r = self.resume()
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.quiet()
                self.assertEqual(self.installed(), "0.1.0" if back else "0.4.0")
                self.assertEqual((self.keep / "taken-back.json").exists(), back)
                self.git("checkout", "-q", "v0.1.0")
                self.sh(str(self.repo / "host" / "bootstrap.sh"))
                self.git("tag", "-d", "v0.4.0")

    def test_everything_is_on_the_disk_before_the_first_change_and_before_the_record_goes(self):
        """A real power cut (tests kill programs, and a killed program loses nothing): up to 30 s of plain copies are only in
        memory. The unit that takes a cut-off upgrade up has to be there, and so has the new release before its record goes."""
        self.trust()
        (self.bin / "sync").write_text(
            f"""#!/bin/bash
[[ $# == 0 ]] || exec {shutil.which("sync")} "$@"
there() {{ [[ -s $1 ]] && echo yes || echo no; }}
echo "$(there {self.units}/paas-upgrade-resume.service) $(there {self.keep}/unfinished.json) $(cat {self.var}/installed-version)" >> {self.tmp.name}/synced
""")
        (self.bin / "sync").chmod(0o755)
        self.assertEqual(self.upgrade("--to", "v0.2.0").returncode, 0)
        self.assertEqual((Path(self.tmp.name) / "synced").read_text().splitlines(), ["yes yes 0.1.0", "yes yes 0.2.0"])
        self.quiet()

    def test_one_that_was_cut_off_before_the_release_was_in_place_is_taken_back_by_itself(self):
        for place in ("before-checkout", "checked-out"):
            with self.subTest(place):
                self.cut(place, extra="MIGRATE = True\n")
                r = self.resume()
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("back on 0.1.0", r.stdout)
                self.assertEqual((self.installed(), self.git("describe", "--tags")), ("0.1.0", "v0.1.0"))
                self.assertEqual((self.etc / "platform.toml").read_text(), "[platform]\n")
                told = json.loads((self.keep / "taken-back.json").read_text())          # for the doctor
                self.assertEqual((told["label"], told["from_version"]), ("v0.4.0", "0.1.0"))
                self.assertIn("cut off before v0.4.0 was in place", told["reason"])
                self.quiet()
                self.git("tag", "-d", "v0.4.0")

    def test_one_that_was_cut_off_with_the_release_in_place_is_tested_and_finished_by_itself(self):
        self.cut("installed")
        r = self.resume()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("v0.4.0 was in place: testing it", r.stdout)
        self.assertEqual((self.installed(), self.git("describe", "--tags")), ("0.4.0", "v0.4.0"))
        self.assertEqual(json.loads((self.var / "install.json").read_text())["release"], "v0.4.0")
        self.assertFalse((self.keep / "taken-back.json").exists())
        self.quiet()

    def test_one_that_was_cut_off_with_a_bad_release_in_place_is_taken_back_by_itself(self):
        self.cut("installed", extra="BREAK = True\nMIGRATE = True\n")
        r = self.resume()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("not serving: hello/production", r.stdout)
        self.assertEqual((self.installed(), (self.etc / "platform.toml").read_text()), ("0.1.0", "[platform]\n"))
        self.quiet()

    def test_one_that_was_cut_off_while_it_went_back_goes_on_going_back_by_itself(self):
        self.cut("going-back", extra="BREAK = True\nMIGRATE = True\n")
        r = self.resume()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((self.installed(), (self.etc / "platform.toml").read_text()), ("0.1.0", "[platform]\n"))
        self.quiet()

    def half(self):
        """A `git checkout` that lost its power: its lock file, a file without its content, one that only the new release has,
        an index that cannot be read."""
        dot = self.repo / ".git"
        (self.repo / "pctl" / "only_next.py").write_text("")
        for f in ("index.lock", "HEAD.lock"):
            (dot / f).write_text("")
        (self.repo / "pctl" / "pctl.py").write_text("")
        (self.repo / "release-signers").unlink()
        (dot / "index").write_bytes(b"DIRC")

    def whole(self, tag):
        self.assertEqual((self.git("describe", "--tags"), self.git("status", "--porcelain")), (tag, ""))
        self.assertEqual([str(f) for f in (self.repo / ".git").rglob("*.lock")], [])

    def test_a_checkout_that_was_cut_off_is_written_again(self):
        """Up to 0.26 git refused to work there from then on (index.lock), or the next upgrade called it local changes."""
        for place, runs in (("before-checkout", "0.1.0"), ("installed", "0.4.0")):
            with self.subTest(place):
                self.cut(place, new="pctl/only_next.py")
                self.half()
                r = self.resume()
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual(self.installed(), runs)
                self.whole(f"v{runs}")
                self.quiet()
                self.git("tag", "-d", "v0.4.0")

    def test_a_checkout_that_was_cut_off_is_written_again_by_a_second_try_too(self):
        for place, to in (("before-checkout", "0.4.0"), ("installed", "0.4.0"), ("before-checkout", "0.2.0")):
            with self.subTest(place, to=to):
                self.cut(place, new="pctl/only_next.py")
                self.half()
                r = self.upgrade("--to", f"v{to}")
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual((self.installed(), self.journal()), (to, None))
                self.whole(f"v{to}")
                self.git("checkout", "-q", "v0.1.0")
                self.sh(str(self.repo / "host" / "bootstrap.sh"))
                self.git("tag", "-d", "v0.4.0")

    def test_the_lock_file_of_a_git_that_is_gone_and_of_one_at_work(self):
        self.trust()
        lock = self.repo / ".git" / "index.lock"
        lock.write_text("")
        r = self.upgrade("--to", "v0.2.0")
        self.assertEqual(r.returncode, 1)
        self.assertIn("another git is at work in", r.stderr)
        self.assertEqual((self.installed(), lock.exists(), self.keep.exists()), ("0.1.0", True, False))
        os.utime(lock, (time.time() - 1000,) * 2)
        self.assertEqual(self.upgrade("--to", "v0.2.0").returncode, 0)
        self.whole("v0.2.0")
        (self.bin / "uptime").write_text("#!/bin/sh\ndate -d '1 minute ago' '+%Y-%m-%d %H:%M:%S'\n")        # the server came back just now
        (self.bin / "uptime").chmod(0o755)
        lock.write_text("")
        os.utime(lock, (time.time() - 90,) * 2)
        self.assertEqual(self.upgrade("--to", "v0.1.0", "--allow-older").returncode, 0)
        self.whole("v0.1.0")

    def test_a_checkout_that_fails_goes_back_and_says_so(self):
        """Up to 0.26 the script stopped there without a word of its own, with Bridge off until somebody ran it again."""
        self.trust()
        self.release("0.4.0", "release", new="pctl/only_next.py")
        self.git("checkout", "-q", "v0.1.0")
        git = shutil.which("git")
        (self.bin / "git").write_text(f"""#!/bin/bash
[[ "$*" == *"checkout -q --detach"* ]] || exec {git} "$@"
{git} -C {self.repo} show v0.4.0:release-signers > {self.repo}/release-signers; : > {self.repo}/pctl/only_next.py
: > {self.repo}/.git/index.lock
echo "error: unable to write file pctl/only_next.py" >&2; exit 1
""")
        (self.bin / "git").chmod(0o755)
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("could not be brought to v0.4.0 (error: unable to write file pctl/only_next.py", r.stdout)
        self.assertIn("back on 0.1.0", r.stdout)
        self.assertEqual(self.installed(), "0.1.0")
        self.whole("v0.1.0")
        self.quiet()

    def test_a_file_of_somebody_elses_where_the_release_has_one(self):
        """git refuses to overwrite it. Up to 0.26 it did so after Bridge and the timers were stopped."""
        self.trust()
        self.release("0.4.0", "release", new="pctl/only_next.py")
        self.git("checkout", "-q", "v0.1.0")
        (self.repo / "pctl" / "only_next.py").write_text("somebody's\n")
        (self.repo / "pctl" / "mine.py").write_text("somebody's\n")
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("where v0.4.0 has some: pctl/only_next.py. Move them away first: nothing was changed", r.stdout + r.stderr)
        self.assertEqual((self.installed(), self.journal(), (self.repo / "pctl" / "only_next.py").read_text()),
                         ("0.1.0", None, "somebody's\n"))
        (self.repo / "pctl" / "only_next.py").rename(self.repo / "moved")
        self.assertEqual(self.upgrade("--to", "v0.4.0").returncode, 0)
        self.assertEqual((self.installed(), (self.repo / "pctl" / "mine.py").read_text()), ("0.4.0", "somebody's\n"))

    def test_an_index_that_cannot_be_read_hides_no_change(self):
        self.trust()
        (self.repo / ".git" / "index").write_bytes(b"DIRC")
        (self.repo / "release-signers").write_text("# mine\n")
        r = self.upgrade("--to", "v0.2.0")
        self.assertEqual(r.returncode, 1)
        self.assertIn("has local changes to tracked files", r.stderr)
        self.git("checkout", "-q", "release-signers")
        (self.repo / ".git" / "index").write_bytes(b"DIRC")
        self.assertEqual(self.upgrade("--to", "v0.2.0").returncode, 0)
        self.whole("v0.2.0")

    def test_what_a_cut_before_the_first_change_left_is_cleared_by_the_next_run(self):
        self.trust()
        self.git("tag", "-d", "v0.3.0")
        for d in ("run-abc123", ".tree.abc123", "tools-abc123"):
            (self.keep / d).mkdir(parents=True)
        self.keep.chmod(0o700)
        self.assertEqual(self.upgrade().returncode, 0)
        self.quiet()

    def test_with_nothing_unfinished_there_is_nothing_to_take_up(self):
        r = self.sh("bash", str(self.repo / "host" / "upgrade.sh"), "--resume")
        self.assertEqual((r.returncode, r.stdout), (0, "nothing to take up: no upgrade is unfinished\n"))

    def test_one_that_went_wrong_both_ways_waits_for_a_person_and_is_not_tried_at_every_boot(self):
        self.trust()
        self.release("0.4.0", "release", extra="BREAK = True\n")
        self.git("checkout", "-q", "v0.1.0")
        (self.var / "fails-on").write_text("0.1.0")
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertEqual(self.journal()["phase"], "needs-person")
        self.assertFalse((self.var / "timers-off").exists())             # what can run, runs
        (self.var / "calls").write_text("")
        r = self.resume()
        self.assertEqual(r.returncode, 0)
        self.assertIn("a person has to look", r.stdout)
        self.assertNotIn("bootstrap", (self.var / "calls").read_text())
        (self.var / "fails-on").unlink()
        self.assertEqual(self.upgrade("--to", "v0.2.0").returncode, 0)
        self.quiet()

    def test_a_run_that_does_not_end_is_not_run_over(self):
        # UPG-08: 0.25 waited, then replaced the modules under a deploy that was still going
        self.trust()
        self.git("tag", "-d", "v0.3.0")
        (self.var / "never-ends").write_text("")
        r = self.upgrade(PAAS_UPGRADE_DRAIN="2")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("paas-jobs.service is still going after 2 s: nothing was changed", r.stdout)
        self.assertEqual((self.installed(), self.git("describe", "--tags")), ("0.1.0", "v0.1.0"))
        self.quiet()
        r = self.upgrade("--force", PAAS_UPGRADE_DRAIN="2")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("it may see", r.stdout)
        self.quiet()

    def test_a_deploy_by_hand_is_waited_for_too(self):
        self.trust()
        self.git("tag", "-d", "v0.3.0")
        lock = Path(self.tmp.name) / "run" / "pctl.lock"
        with open(lock, "w") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            r = self.upgrade(PAAS_UPGRADE_DRAIN="3")
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("a pctl command that changes something is still going", r.stdout)
        self.assertEqual(self.upgrade().returncode, 0)

    def test_a_job_that_runs_is_waited_for_where_the_release_before_would_end_it(self):
        """The installation starts the Docker guard anew. A release up to 0.26 calls a job whose connection ends then failed, and removes its container in the
        middle of its work (R14-332); a later one has it go on."""
        self.trust()
        self.git("tag", "-d", "v0.3.0")
        (self.bin / "docker").write_text('#!/bin/sh\n[ "$*" = "ps --filter label=paas.job --format {{.Names}}" ] && [ -f "$PAAS_VAR/job" ] '
                                         "&& echo paas-job-hello-production-report-1a2b3c4d\nexit 0\n")
        (self.bin / "docker").chmod(0o755)
        (self.var / "job").write_text("")
        r = self.upgrade(PAAS_UPGRADE_DRAIN="2")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("paas-job-hello-production-report-1a2b3c4d is still going after 2 s: nothing was changed", r.stdout)
        self.assertEqual(self.installed(), "0.1.0")
        self.git("checkout", "-q", "main")
        for version in ("0.4.0", "0.5.0"):
            (self.repo / "pctl" / "jobs.py").write_text(re.search(r"^def outlived\(.*$", (ROOT / "pctl/jobs.py").read_text(), re.M)[0] + "\n    pass\n")
            self.release(version, "release")
        self.git("checkout", "-q", "v0.1.0")
        self.assertEqual(self.upgrade("--to", "v0.4.0", "--force", PAAS_UPGRADE_DRAIN="2").returncode, 0)
        r = self.upgrade(PAAS_UPGRADE_DRAIN="2")
        self.assertEqual((r.returncode, self.installed()), (0, "0.5.0"), r.stdout + r.stderr)

    def test_back_to_the_release_before_with_one_command_and_no_network(self):
        self.trust()
        self.git("tag", "-d", "v0.3.0")
        self.assertIn("no release to go back to", self.upgrade("--rollback").stderr)
        self.assertEqual(self.upgrade().returncode, 0)
        self.git("remote", "add", "origin", "https://192.0.2.1/none.git")            # a fetch would fail
        self.git("tag", "-d", "v0.1.0")                                                # and the tag is not needed
        r = self.upgrade("--rollback")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.installed(), "0.1.0")
        r = self.upgrade("--rollback")                                                 # and forward again
        self.assertEqual((r.returncode, self.installed()), (0, "0.2.0"), r.stdout + r.stderr)

    def test_the_way_back_it_names_is_one_that_the_release_now_here_knows(self):
        # after going back to 0.25.0 it said `./install.sh --rollback`, which that release's installer does not have
        self.trust()
        self.git("tag", "-d", "v0.3.0")
        r = self.upgrade()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("to go back to 0.1.0: sudo ./install.sh --upgrade --to v0.1.0", r.stdout)
        self.git("checkout", "-q", "v0.2.0")
        (self.repo / "install.sh").write_text('case $1 in\n  --rollback) exec host/upgrade.sh --rollback ;;\nesac\n')
        self.release("0.4.0", "release")
        self.git("checkout", "-q", "v0.2.0")
        r = self.upgrade("--to", "v0.4.0")
        self.assertIn("to go back to 0.2.0: sudo ./install.sh --rollback", r.stdout, r.stderr)
        self.git("tag", "-d", "v0.4.0")
        r = self.upgrade("--rollback")
        self.assertEqual((r.returncode, self.installed()), (0, "0.2.0"), r.stdout + r.stderr)
        self.assertRegex(r.stdout, r"to go back to 0\.4\.0: sudo \./install\.sh --upgrade --to [0-9a-f]{12}\n")
        self.assertNotIn("sudo ./install.sh --rollback", r.stdout)

    def test_an_older_release_is_installed_by_the_newer_one_s_script(self):
        # what the newer release left behind (its journal, its units) is known to the newer script only
        self.trust()
        (self.repo / "host" / "upgrade.sh").write_text("#!/bin/sh\necho the old script ran; exit 9\n")
        self.release("0.0.9", "release")
        self.git("checkout", "-q", "v0.1.0")
        r = self.upgrade("--to", "v0.0.9", "--allow-older")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.installed(), "0.0.9")

    def test_a_state_an_older_release_cannot_read_is_not_given_to_it(self):
        # UPG-18
        self.trust()
        self.keep.mkdir(mode=0o700)
        (self.keep / "format.json").write_text('{"format": 2, "min_reader": 2, "version": "0.1.0"}')
        r = self.upgrade("--to", "v0.2.0")
        self.assertEqual(r.returncode, 1)
        self.assertIn("reads this platform's state up to format 1", r.stderr)
        self.assertEqual(self.installed(), "0.1.0")

    def test_what_the_new_release_asks_is_said_before_anything_is_asked(self):
        """R15-42: its own list, from its own files, before the question; and the installed one's afterwards."""
        self.trust()
        (self.repo / "pctl" / "upgradelist.py").write_text('"""list"""\n')
        said = "import sys, os\nif 'upgrade-list' in sys.argv:\n    print('LOOKED', *sys.argv[1:], os.path.exists(os.path.join(os.path.dirname(__file__), 'upgradelist.py')))\n    sys.exit(1)\n"
        self.release("0.4.0", "release", extra=said)
        self.git("checkout", "-q", "v0.1.0")
        r = subprocess.run(["bash", str(self.repo / "host" / "upgrade.sh"), "--to", "v0.4.0"], env=self.env(TMPDIR=self.tmp.name), capture_output=True, text=True, stdin=subprocess.DEVNULL)
        self.assertIn("  LOOKED upgrade-list --look --from 0.1.0 True", r.stdout)
        self.assertIn("answer needed", r.stderr)
        self.assertEqual(self.installed(), "0.1.0")
        self.assertEqual(list(Path(self.tmp.name).glob("paas-look.*")), [])
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("upgrade-list", r.stdout.partition("==> Upgraded")[2])
        self.assertNotIn("What it asks of this server", self.upgrade("--rollback").stdout)

    def test_what_the_older_release_does_not_know_is_said_before_going_back(self):
        """R15-86: by what runs now, before the question. A release that cannot say it says nothing."""
        self.trust()
        knows = Path(self.tmp.name) / "knows"
        look = (f"import os, sys\nif 'upgrade-list' in sys.argv and os.path.exists({str(knows)!r}):\n    ask = '--help' in sys.argv\n"
                "    print('--back-to X.Y.Z' if ask else ' '.join(['SAID', *sys.argv[1:]]))\n    sys.exit(not ask)\n")
        self.pctl.write_text(self.pctl.read_text().replace("import json, os, sys\n", "import json, os, sys\n" + look, 1))
        knows.touch()
        self.release("0.4.0", "release")
        self.git("checkout", "-q", "v0.1.0")
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("does not know", r.stdout)
        r = subprocess.run(["bash", str(self.repo / "host" / "upgrade.sh"), "--rollback"], env=self.env(), capture_output=True, text=True, stdin=subprocess.DEVNULL)
        self.assertIn("answer needed", r.stderr)
        self.assertIn("==> What 0.1.0 does not know\n  SAID upgrade-list --look --back-to 0.1.0\n", r.stdout)
        self.assertEqual(self.installed(), "0.4.0")
        r = self.upgrade("--rollback")
        self.assertEqual((r.returncode, self.installed()), (0, "0.1.0"), r.stdout + r.stderr)
        self.assertLess(r.stdout.index("SAID upgrade-list --look --back-to 0.1.0"), r.stdout.index("==> Preparing"))
        knows.unlink()
        self.upgrade("--to", "v0.4.0")
        r = self.upgrade("--rollback")
        self.assertEqual((r.returncode, "does not know" in r.stdout), (0, False), "one that has no such look")

    def test_the_plan_says_when_nobody_has_gone_this_way(self):
        """R15-40: a release is tried from the one before and from a few older ones. A server that skips more than that was told nothing."""
        self.trust()
        (self.repo / "release").mkdir()
        lst = self.repo / "release" / "upgrades.json"
        for frm, says, stop in ((["0.1.0", "0.3.0"], "tried      from 0.1.0 to 0.4.0 in one go", None),
                                (["0.10.0", "0.2.0", "0.3.0"], "nobody has tried the way from 0.1.0 to 0.4.0 in one go; tried were the ones from 0.2.0, 0.3.0, 0.10.0", "v0.2.0"),
                                (["0.0.9"], "nobody has tried the way from 0.1.0 to 0.4.0 in one go; tried were the ones from 0.0.9", None)):
            with self.subTest(frm=frm):
                self.git("checkout", "-q", "main")
                lst.write_text(json.dumps({"to": "0.4.0", "from": {v: {"how": "gate"} for v in frm}}))
                self.release("0.4.0", "release")
                self.git("checkout", "-q", "v0.1.0")
                r = subprocess.run(["bash", str(self.repo / "host" / "upgrade.sh"), "--to", "v0.4.0"], env=self.env(), capture_output=True, text=True, stdin=subprocess.DEVNULL)
                self.assertIn(says, r.stdout)
                self.assertLess(r.stdout.index(says), len(r.stdout))
                self.assertIn("answer needed", r.stderr, "it is said before anything is asked")
                self.assertEqual(f"--upgrade --to {stop}" in r.stdout, bool(stop), r.stdout)
                self.git("tag", "-d", "v0.4.0")
        for text in ('{"to": "0.3.9", "from": {"0.0.9": {}}}', "[]", "{", '{"to": "0.4.0", "from": {"0.0.9; rm": {}}}', None):
            with self.subTest(text=text):
                self.git("checkout", "-q", "main")
                lst.write_text(text) if text else lst.unlink()
                self.release("0.4.0", "release")
                self.git("checkout", "-q", "v0.1.0")
                r = self.upgrade("--to", "v0.4.0") if text is None else subprocess.run(
                    ["bash", str(self.repo / "host" / "upgrade.sh"), "--to", "v0.4.0"], env=self.env(), capture_output=True, text=True, stdin=subprocess.DEVNULL)
                self.assertNotIn("tried", r.stdout)
                self.assertIn("==> Plan", r.stdout)
                self.assertNotIn("Traceback", r.stderr)
                self.assertEqual(r.returncode, 0 if text is None else 1, r.stderr)
                self.git("tag", "-d", "v0.4.0")

    def test_the_plan_says_what_it_does_to_the_apps_and_when_there_is_no_way_back(self):
        self.trust()
        (self.repo / "pctl" / "stateformat.py").write_text((ROOT / "pctl" / "stateformat.py").read_text()
                                                           .replace("\nFORMAT = 1", "\nFORMAT = 3").replace("\nMIN_READER = 1", "\nMIN_READER = 3"))
        self.release("0.4.0", "release", extra="RENDER_VERSION = 9\n")
        self.git("checkout", "-q", "v0.1.0")
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("every app is deployed again at the first reconcile after it (1 environment(s))", r.stdout)
        self.assertIn("there is NO way back to 0.1.0", r.stdout)
        self.assertNotIn("--rollback", r.stdout)
        self.assertEqual(json.loads((self.keep / "format.json").read_text())["min_reader"], 3)
        self.assertIn("up to format 1", self.upgrade("--rollback").stderr)

    def test_going_back_leaves_no_unit_and_no_program_of_the_newer_release(self):
        # UPG-17 and UPG-10
        self.trust()
        (self.tools / "restic").write_text("restic of 0.1.0\n")
        (self.repo / "host" / "systemd").mkdir()
        (self.repo / "host" / "systemd" / "paas-new.timer").write_text("[Timer]\n")
        self.release("0.4.0", "release", extra="BREAK = True\nNEWTOOL = True\n")
        self.git("checkout", "-q", "v0.1.0")
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("removed  paas-new.timer (not part of 0.1.0)", r.stdout)
        self.assertEqual(list(self.units.iterdir()), [])
        self.assertIn("stopped paas-new.timer", (self.var / "calls").read_text())
        self.assertEqual((self.tools / "restic").read_text(), "restic of 0.1.0\n")
        self.quiet()

    def test_a_release_that_does_not_start_here_changes_nothing(self):
        self.trust()
        self.release("0.4.0", "release", extra='raise ImportError("no module named x")\n')
        self.git("checkout", "-q", "v0.1.0")
        (self.var / "calls").write_text("")
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("does not start on this server (ImportError: no module named x): nothing was changed", r.stdout)
        self.assertEqual((self.installed(), self.calls()), ("0.1.0", []))
        self.assertIsNone(self.journal())

    def test_an_image_it_cannot_have_changes_nothing(self):
        self.trust()
        (self.repo / "edge").mkdir()
        (self.repo / "edge" / "compose.yaml").write_text("services:\n  edge:\n    image: caddy@sha256:" + "a" * 64 + "\n")
        self.release("0.4.0", "release")
        self.git("checkout", "-q", "v0.1.0")
        (self.bin / "docker").write_text('#!/bin/sh\n[ "$1" = ps ] && exit 0\nexit 1\n'); (self.bin / "docker").chmod(0o755)
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("could not be pulled: nothing was changed", r.stdout)
        self.assertEqual(self.installed(), "0.1.0")

    def test_the_way_back_is_whole_even_when_its_directory_was_damaged(self):
        self.cut("installed", extra="BREAK = True\n")
        (Path(self.journal()["from_tree"]) / "pctl" / "pctl.py").write_text("half")
        r = self.resume()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("back on 0.1.0", r.stdout)
        self.quiet()

    def test_from_025_whose_script_hands_over_one_file(self):
        # 0.25's upgrade.sh ends in `exec bash /tmp/paas-upgrade.XXXXXX --continue`, with the new release's script in it;
        # what ran before has no directory of its own, so its installer comes from the checkout
        self.git("rm", "-q", "host/releases.sh")
        self.release("0.2.5", "release")
        shutil.copy(ROOT / "host" / "releases.sh", self.repo / "host" / "releases.sh")
        self.trust()
        for version, extra, rc in (("0.2.6", "BREAK = True\nMIGRATE = True\n", 1), ("0.2.7", "", 0)):
            self.git("checkout", "-q", "v0.2.5"); self.sh(str(self.repo / "host" / "bootstrap.sh"))
            shutil.copy(ROOT / "host" / "releases.sh", self.repo / "host" / "releases.sh")
            self.release(version, "release", extra=extra)
            self.git("checkout", "-q", "v0.2.5")
            fd, tmp = tempfile.mkstemp(prefix="paas-upgrade.", dir="/tmp")
            os.close(fd)
            shutil.copy(ROOT / "host" / "upgrade.sh", tmp)
            r = self.sh("bash", tmp, "--continue", "--yes", PAAS_UPGRADE_HERE=str(self.repo), PAAS_UPGRADE_LABEL=f"v{version}",
                        PAAS_UPGRADE_FROM=self.git("rev-parse", "v0.2.5^{commit}"), PAAS_UPGRADE_TO=self.git("rev-parse", f"v{version}^{{commit}}"))
            self.assertEqual(r.returncode, rc, r.stdout + r.stderr)
            self.assertEqual(self.installed(), "0.2.7" if rc == 0 else "0.2.5")
            self.assertEqual((self.etc / "platform.toml").read_text(), "[platform]\n")
            self.assertFalse(Path(tmp).exists())
            self.quiet()

    def test_going_back_is_held_to_the_same_test_as_the_upgrade(self):
        # UPG-05: the front door alone answers although nothing could be written
        self.trust()
        self.release("0.4.0", "release")
        self.git("checkout", "-q", "v0.1.0")
        self.sh(str(self.repo / "host" / "bootstrap.sh"))
        (self.var / "installed-version").write_text("")                   # what a full disk leaves of the module
        (self.var / "writes-nothing").write_text("")
        r = self.upgrade("--to", "v0.4.0", "--from", "v0.1.0")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("did not come back cleanly either: what is installed is not 0.1.0", r.stdout)
        self.assertNotIn("back on 0.1.0", r.stdout)
        self.assertEqual(self.journal()["from_version"], "0.1.0")         # the next try still knows
        (self.var / "writes-nothing").unlink()
        self.assertEqual(self.upgrade("--to", "v0.4.0").returncode, 0)

    def test_the_same_release_over_itself_does_not_claim_a_way_back(self):
        self.trust()
        (self.var / "broken").write_text("")
        (Path(self.tmp.name) / "pctl.py").write_text("")                  # a damaged module
        (self.var / "installed-version").write_text("")
        (self.var / "fails-on").write_text("0.1.0")
        r = self.upgrade("--to", "v0.1.0")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("no other release to go back to", r.stdout)
        self.assertNotIn("Going back", r.stdout)

    def test_no_copy_of_the_configuration_no_upgrade(self):
        # UPG-07: "kept ..." was printed over a tar that had failed
        self.trust()
        self.git("tag", "-d", "v0.3.0")
        (self.bin / "tar").write_text(f'#!/bin/sh\ncase "$*" in *czf*) echo "No space left on device" >&2; exit 2;; esac\n'
                                      f'exec {shutil.which("tar")} "$@"\n')
        (self.bin / "tar").chmod(0o755)
        (self.var / "calls").write_text("")
        r = self.upgrade()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("nothing was changed", r.stdout)
        self.assertEqual((self.installed(), self.git("describe", "--tags"), self.calls()), ("0.1.0", "v0.1.0", []))
        self.assertEqual([p.suffix for p in self.keep.iterdir()], [".log"])

    def test_a_server_that_fails_the_new_checks_is_left_alone(self):
        self.trust()
        (self.repo / "host" / "preflight.sh").write_text('#!/bin/sh\necho "  FAIL  package manager busy"; exit 1\n')
        self.release("0.4.0", "release")
        self.git("checkout", "-q", "v0.1.0")
        (self.var / "calls").write_text("")
        r = self.upgrade("--to", "v0.4.0")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("package manager busy", r.stdout)
        self.assertEqual((self.installed(), self.git("describe", "--tags"), self.calls()), ("0.1.0", "v0.1.0", []))
        self.assertIsNone(self.journal())
        self.assertEqual([p.suffix for p in self.keep.iterdir()], [".log"])      # no tree left over

    def test_two_at_once_are_refused(self):
        self.trust()
        self.git("tag", "-d", "v0.3.0")
        self.keep.mkdir(mode=0o700)
        fd = os.open(self.keep, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        r = self.upgrade()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("another upgrade is running", r.stdout)
        self.assertEqual(self.installed(), "0.1.0")

    def test_a_terminal_that_goes_away_does_not_end_it(self):
        self.trust()
        self.git("tag", "-d", "v0.3.0")
        (self.var / "slow").write_text("")
        p = subprocess.Popen(["bash", str(self.repo / "host" / "upgrade.sh"), "--yes"], env=self.env(), stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        for _ in range(100):
            if self.journal():
                break
            time.sleep(0.1)
        self.assertEqual(self.installed(), "0.1.0")
        os.killpg(p.pid, signal.SIGHUP)                                   # the SSH session's whole process group
        p.communicate(timeout=20)
        for _ in range(100):
            if "==> Upgraded" in next(self.keep.glob("*.log")).read_text() and not (self.var / "timers-off").exists():
                break
            time.sleep(0.1)
        self.assertEqual(self.installed(), "0.2.0")
        self.assertIn("==> Upgraded", next(self.keep.glob("*.log")).read_text())
        self.assertFalse((self.var / "timers-off").exists())


class ProxyIsLeftAlone(unittest.TestCase):
    """Docker restarted a few seconds before, and each container is "starting" until its next check: the proxy was made anew for that (R14-320)."""
    def test_it_is_waited_for(self):
        lines = re.search(r"^proxy_checked\(\) \{.*?^\}\n", (ROOT / "host" / "bootstrap.sh").read_text(), re.S | re.M)[0]
        with tempfile.TemporaryDirectory() as d:
            for said, rc, waited in ((["starting"] * 9 + ["healthy"], 0, 9), (["healthy"], 0, 0), (["starting", "unhealthy"], 0, 1),      # sick: the watchdog's
                                     (["starting"] * 99, 1, 20), (["starting", ""], 1, 1), ([], 1, 0)):
                (Path(d) / "said").write_text("".join(f"{x}\n" for x in said))
                fakes = f"""docker() {{ [[ -s {d}/said ]] || return 1; head -n 1 {d}/said; sed -i 1d {d}/said; }}; sleep() {{ echo waited; }}"""
                r = subprocess.run(["bash", "-c", f"set -euo pipefail\n{fakes}\n{lines}\nif proxy_checked; then exit 0; else exit 1; fi"], capture_output=True, text=True, timeout=30)
                self.assertEqual((r.returncode, r.stdout.split().count("waited"), r.stderr), (rc, waited, ""), said[:3])


class Bootstrap(unittest.TestCase):
    """The two helpers of host/bootstrap.sh an upgrade depends on, run on their own."""

    def run_(self, name, script, **env):
        text = (ROOT / "host" / "bootstrap.sh").read_text()
        m = re.search(rf"^{name}\(\) \{{.*?^\}}$", text, re.S | re.M)
        self.assertIsNotNone(m, name)
        return subprocess.run(["bash", "-c", f"set -euo pipefail\nbump() {{ echo \"changed: $*\"; }}\n{m[0]}\n{script}"],
                              capture_output=True, text=True, env={**os.environ, **env})

    def test_a_module_that_cannot_be_written_stops_the_run_and_keeps_the_old_one(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            (t / "bin").mkdir()
            (t / "bin" / "install").write_text('#!/bin/sh\nfor d; do :; done; : > "$d"\n')     # a full disk: an empty file
            (t / "bin" / "install").chmod(0o755)
            (t / "new.py").write_text("new"); (t / "lib").mkdir(); (t / "lib" / "m.py").write_text("old")
            call = f'install_file "{t}/new.py" "{t}/lib/m.py" 0755 && echo yes || true\necho went on'
            r = self.run_("install_file", call, PATH=f"{t / 'bin'}:{os.environ['PATH']}")
            self.assertEqual((r.returncode, r.stdout), (1, ""), r.stderr)
            self.assertIn("could not be written", r.stderr)
            self.assertEqual(([p.name for p in (t / "lib").iterdir()], (t / "lib" / "m.py").read_text()), (["m.py"], "old"))
            r = self.run_("install_file", call)
            self.assertEqual((r.returncode, r.stdout), (0, f"changed: {t}/lib/m.py\nyes\nwent on\n"))
            self.assertEqual(self.run_("install_file", call).stdout, "went on\n")

    def test_an_enabled_timer_that_is_off_is_started_unless_an_upgrade_holds_it(self):
        stub = 'systemctl() { echo "systemctl $*"; [[ $1 != is-active ]]; }\nstart_timer paas-jobs.timer; start_timer paas-intake.socket'
        self.assertIn("systemctl start paas-jobs.timer", self.run_("start_timer", stub).stdout)
        self.assertNotIn("socket", self.run_("start_timer", stub).stdout)
        self.assertEqual(self.run_("start_timer", stub, PAAS_TIMERS_HELD="1").stdout, "")


if __name__ == "__main__":
    unittest.main()
