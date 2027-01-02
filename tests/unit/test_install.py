"""install.sh: the parts that can be checked without a host - options, input checks and the configuration it
writes on a first install. The system steps are host/preflight.sh and host/bootstrap.sh, covered by the VM runs."""
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "install.sh"
TEMPLATE = ROOT / "host" / "files" / "platform.production.toml"
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import asroot  # noqa: E402
import builder  # noqa: E402


def run(*args: str, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True, stdin=subprocess.DEVNULL, env=env)


def fake_sshd(d: str, ports: list[int]) -> dict:
    """PATH with an `sshd -T` that reports these ports and a systemctl that knows no ssh.socket."""
    Path(d, "sshd").write_text("#!/bin/sh\n" + "".join(f"echo port {p}\n" for p in ports) + "echo addressfamily any\n")
    Path(d, "systemctl").write_text("#!/bin/sh\nexit 3\n")
    for f in ("sshd", "systemctl"):
        Path(d, f).chmod(0o755)
    return {**os.environ, "PATH": f"{d}:{os.environ['PATH']}"}


class Firewall(unittest.TestCase):
    """The installer's own lines from the firewall to the end of the check, on a server that serves something already (R14-317)."""
    WEB = ('tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=7,fd=6))\ntcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=7,fd=8))\n')
    SSH = 'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'

    def goes(self, *, sockets: str = "", passes: bool = True, yes: bool = True, harden: bool = True, mode: str = "install", on: bool = False, rules: str = "",
             banning: bool = True) -> tuple[int, str, list[str]]:
        text = SCRIPT.read_text()
        lines = re.search(r"^harden\(\) \{.*?^\[\[ \$MODE == check \]\] && [^\n]*\n", text, re.S | re.M)[0]
        tools = re.search(r"^say\(\) .*?^die\(\) [^\n]*\n", text, re.S | re.M)[0] + re.search(r"^ask\(\) \{.*?^\}\n", text, re.S | re.M)[0]
        with tempfile.TemporaryDirectory() as d:
            t = Path(d)
            for x in ("bin", "host", "pctl", "etc/ufw"):
                (t / x).mkdir(parents=True)
            (t / "pctl" / "ufwrules.py").write_text((ROOT / "pctl" / "ufwrules.py").read_text())
            (t / "host" / "ssh-ports.sh").write_text((ROOT / "host" / "ssh-ports.sh").read_text().replace("/etc/ufw", f"{d}/etc/ufw"))
            (t / "etc/ufw/user.rules").write_text(rules)
            (t / "sockets").write_text(self.SSH + sockets)
            (t / "ufw").write_text("active" if on else "inactive")
            for name, body in (("host/preflight.sh", f'echo "preflight $PAAS_PREFLIGHT_INSTALLER $(cat "$D/ufw")" >> "$D/did"; echo the check; exit {0 if passes else 1}'),
                               ("bin/ufw", 'case "$*" in status*) echo "Status: $(cat "$D/ufw")";; *enable) printf active > "$D/ufw"; echo "ufw $*" >> "$D/did";; *) echo "ufw $*" >> "$D/did";; esac'),
                               ("bin/ss", 'case $1 in -Htulnp) cat "$D/sockets";; *) cut -d " " -f 2- "$D/sockets";; esac'), ("bin/sshd", "echo port 22"),
                               ("bin/fail2ban-client", ""), ("bin/dpkg-query", "echo install ok installed"),
                               ("bin/systemctl", f'case "$*" in "is-active -q fail2ban") exit {0 if banning else 3};; is-active*) exit 3;; esac')):
                (t / name).write_text(f"#!/bin/bash\n{body}\n")
                (t / name).chmod(0o755)
            head = f'set -euo pipefail\nHERE={d} YES={int(yes)} HARDEN={int(harden)} MODE={mode}\n. {d}/host/ssh-ports.sh\n'
            r = subprocess.run(["bash", "-c", head + tools + lines + "say installs"], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60,
                               env={**os.environ, "PATH": f"{d}/bin:{os.environ['PATH']}", "D": d})
            did = (t / "did").read_text().splitlines() if (t / "did").exists() else []
        return r.returncode, r.stdout + r.stderr, did

    def test_a_fresh_server(self):
        rc, said, did = self.goes()
        self.assertEqual((rc, said.splitlines()[-1]), (0, "installs"))
        self.assertEqual([did[0], did[-1]], ["preflight 1 inactive", "preflight 0 active"])
        self.assertIn("ufw allow 22/tcp comment SSH", did)
        self.assertEqual(said.count("the check"), 1)                       # what the first look found is shown when it is in the way

    def test_what_is_in_the_way_is_said_before_the_firewall_goes_up(self):
        rc, said, did = self.goes(passes=False)
        self.assertEqual((rc, did), (1, ["preflight 1 inactive"]))
        self.assertIn("the check\n", said)
        self.assertIn("nothing was installed", said)

    def test_with_nobody_to_ask_a_site_is_not_closed(self):
        rc, said, did = self.goes(sockets=self.WEB)
        self.assertEqual((rc, did), (1, ["preflight 1 inactive"]))
        self.assertIn("80/tcp (nginx), 443/tcp (nginx)", said)
        self.assertIn("nothing was changed", said)

    def test_somebody_who_is_asked_is_told_what_would_be_closed(self):
        rc, said, did = self.goes(sockets=self.WEB, yes=False)             # no terminal here: the question itself is the answer
        self.assertEqual((rc, did), (1, ["preflight 1 inactive"]))
        self.assertRegex(said, r"Enable it now, allowing only SSH \(22/tcp\).*80/tcp \(nginx\), 443/tcp \(nginx\)\. - answer needed")

    def test_with_a_rule_for_it_the_installation_goes_on(self):
        rc, _, did = self.goes(sockets=self.WEB, rules="### tuple ### allow tcp 80,443 0.0.0.0/0 any 0.0.0.0/0 Nginx%20Full - in\n")
        self.assertEqual((rc, did[-1]), (0, "preflight 0 active"))

    @asroot.needed("the check before an installation goes on for root only")
    def test_a_firewall_that_is_on_is_left_as_it_is(self):
        """Also one without a rule for SSH that is meant for everybody: with --yes it got one, and the server stood open to the internet (R14-319)."""
        for banning in (True, False):
            rc, said, did = self.goes(sockets=self.WEB, on=True, banning=banning)
            self.assertEqual((rc, did), (0, ["preflight 1 active", "preflight 0 active"]), said)

    def test_ssh_without_a_rule_is_a_warning(self):
        for rules, want in (("", ["  warn  ufw has no rule for SSH (22/tcp): no new connection comes in from outside. To let everybody in: ufw allow 22/tcp"]),
                            ("Anywhere on tailscale0     ALLOW IN    Anywhere\n", ["  ok    ufw allows SSH (22/tcp)"])):
            said = TestInstall.preflight(self, "", Path(os.devnull), None, more={
                "ufw": f"cat <<'E'\nStatus: active\n\n{rules}E", "sshd": "echo port 22", "systemctl": "exit 3"})      # this machine's SSH may be elsewhere
            self.assertEqual([ln for ln in said if "SSH" in ln], want)

    def test_a_trial_beside_a_web_server(self):
        """It opens 80 and 443 for itself: with a web server there it installed everything and ended with an error of its last step."""
        lines = re.search(r"^  has=\$\(ss .*?needs neither port\"\n", SCRIPT.read_text(), re.S | re.M)[0]
        for who, trial, rc in (("0.0.0.0:80", 3, 1), ("[::]:443", 3, 1), ("127.0.0.1:80", 3, 0), ("[::1]:80", 3, 0), ("0.0.0.0:80", 0, 0)):
            r = subprocess.run(["bash", "-c", "set -euo pipefail; die() { echo \"$*\"; exit 1; }; systemctl() { return %d; }; ss() { echo '%s'; }\n%s" % (
                trial, f'LISTEN 0 511 {who} 0.0.0.0:* users:(("nginx",pid=7,fd=6),("nginx",pid=8,fd=6))', lines)], capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, rc, (who, r.stdout, r.stderr))
            self.assertIn("on this server nginx has them. Nothing was changed" if rc else "", r.stdout)

    def test_the_check_alone_and_without_hardening(self):
        self.assertEqual(self.goes(sockets=self.WEB, mode="check")[2], ["preflight 1 inactive"])
        self.assertEqual(self.goes(sockets=self.WEB, harden=False)[2], ["preflight 0 inactive"])


class TestInstall(unittest.TestCase):
    def test_syntax(self):
        self.assertEqual(subprocess.run(["bash", "-n", str(SCRIPT)]).returncode, 0)

    def test_help_lists_every_option_and_nothing_else(self):
        r = run("--help")
        self.assertEqual(r.returncode, 0, r.stderr)
        for opt in ("--domain", "--name", "--yes", "--no-harden", "--check", "--finish", "--print-config", "--upgrade", "--rollback", "--repair", "--trial", "--address"):
            self.assertIn(opt, r.stdout)
        self.assertNotIn("set -euo", r.stdout)

    def test_config_changes_only_the_domain_the_name_and_the_memory_budget(self):
        with tempfile.TemporaryDirectory() as d:
            r = run("--print-config", "--domain", "Example.ORG", "--name", "North Harbour", env=fake_sshd(d, [22]))
        self.assertEqual(r.returncode, 0, r.stderr)
        conf = tomllib.loads(r.stdout)
        self.assertEqual((conf["platform"]["domain"], conf["platform"]["instance_name"]), ("example.org", "North Harbour"))
        want, got = TEMPLATE.read_text().splitlines(), r.stdout.splitlines()
        self.assertEqual(len(want), len(got))
        changed = [(a, b) for a, b in zip(want, got) if a != b]
        self.assertEqual(len(changed), 3, changed)
        # the budget is sized from this machine's memory, in the template's own line (pctl/hostprofile.py's sum)
        self.assertRegex(conf["platform"]["memory_budget"], r"^[0-9]+m$")
        budget = int(conf["platform"]["memory_budget"][:-1])
        with open("/proc/meminfo") as f:
            total = next(int(line.split()[1]) // 1024 for line in f if line.startswith("MemTotal:"))
        self.assertEqual(budget, max(512, (total - 300 - max(1024, total // 10) - 512 - 256) // 256 * 256))
        self.assertEqual(budget % 256, 0)
        # every security-relevant default of the reviewed template is still there
        shipped = tomllib.loads(TEMPLATE.read_text())
        self.assertEqual(conf["policy"], shipped["policy"])
        for k in ("require_signed_commits", "allowed_public_ports", "auto_rollback_window", "allowed_signers"):
            self.assertEqual(conf["platform"][k], shipped["platform"][k])

    def test_ssh_on_another_port_is_the_public_port_that_is_allowed(self):
        with tempfile.TemporaryDirectory() as d:
            r = run("--print-config", "--domain", "example.org", env=fake_sshd(d, [2222, 22]))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(tomllib.loads(r.stdout)["platform"]["allowed_public_ports"], [22, 2222])
            r = run("--print-config", "--domain", "example.org", env=fake_sshd(d, [41022]))
            self.assertEqual(tomllib.loads(r.stdout)["platform"]["allowed_public_ports"], [41022])
            out = subprocess.run(["bash", "-c", f". {ROOT}/host/ssh-ports.sh; ssh_ports"], capture_output=True, text=True,
                                 env=fake_sshd(d, []))
            self.assertEqual(out.stdout.strip(), "22")                     # nothing readable: the usual port

    @asroot.needed("the check before an installation goes on for root only")
    def test_over_another_release_it_is_an_upgrade_or_nothing(self):
        """get.sh on a server with 0.24 changed its version with no copy, no check and no way back (UPG-14)."""
        with tempfile.TemporaryDirectory() as d:
            repo, pctl = Path(d, "repo"), Path(d, "pctl")
            for f in ("install.sh", "host/ssh-ports.sh", "host/os.sh", "host/files/platform.production.toml", "pctl/product.py", "pctl/pctl.py"):
                (repo / f).parent.mkdir(parents=True, exist_ok=True)
                (repo / f).write_bytes((ROOT / f).read_bytes())
            for f, text in (("bootstrap", "echo BOOTSTRAP; exit 7"), ("preflight", "echo PREFLIGHT"), ("upgrade", 'echo "UPGRADE $*"')):
                (repo / "host" / f"{f}.sh").write_text(f"#!/bin/bash\n{text}\n")
                (repo / "host" / f"{f}.sh").chmod(0o755)
            version = next(line.split('"')[1] for line in (repo / "pctl/pctl.py").read_text().splitlines() if line.startswith("VERSION = "))
            pctl.write_text('#!/bin/sh\necho \'{"version": "0.1.0"}\'\n')
            pctl.chmod(0o755)
            env = {**os.environ, "PAAS_PCTL": str(pctl), "GIT_CONFIG_GLOBAL": os.devnull}
            git = lambda *a: subprocess.run(["git", "-C", str(repo), "-c", "user.name=T", "-c", "user.email=t@example.invalid", *a],  # noqa: E731
                                            check=True, capture_output=True, env=env)
            # --no-harden wherever it goes on: this machine's firewall is not the test's
            sh = lambda *a: subprocess.run(["bash", str(repo / "install.sh"), *a], capture_output=True, text=True, stdin=subprocess.DEVNULL, env=env)  # noqa: E731
            git("init", "-q"); git("add", "-A"); git("commit", "-q", "-m", "x")
            r = sh("--yes", "--no-harden")                                         # no release: refused, with the command
            self.assertEqual(r.returncode, 1)
            self.assertIn("0.1.0 is installed here", r.stderr)
            self.assertIn("--upgrade --to", r.stderr)
            self.assertNotIn("PREFLIGHT", r.stdout)
            git("tag", f"v{version}")
            r = sh("--yes", "--no-harden")
            self.assertEqual((r.returncode, r.stdout.splitlines()[-1]), (0, f"UPGRADE --yes --to v{version}"), r.stderr)
            self.assertIn("git checkout v0.1.0", sh("--finish").stderr)            # finishing what another version began
            self.assertIn("PREFLIGHT", sh("--repair", "--yes", "--no-harden").stdout)   # on purpose, by hand
            pctl.write_text(f'#!/bin/sh\necho \'{{"version": "{version}"}}\'\n')
            self.assertIn("PREFLIGHT", sh("--yes", "--no-harden").stdout)          # the same release again: as before
            self.assertEqual(sh("--rollback").stdout.splitlines()[-1], "UPGRADE --rollback")

    def test_the_closing_text_runs_nothing(self):
        """Its here-document is expanded, so a bare `command` in it would run as root (up to 0.25: pctl ingress). Printed here by a shell in which every
        command is a trap: only `cat` is let through."""
        closing = re.findall(r"cat <<EOF\n.*?\nEOF\n", SCRIPT.read_text(), re.S)
        self.assertGreaterEqual(len(closing), 2)
        for text in closing:
            r = subprocess.run(["/bin/bash", "-c", 'cat() { /bin/cat; }; command_not_found_handle() { echo "ran $*" >&2; }; PATH=/nonexistent\n' + text],
                               env={k: k.lower() for k in set(re.findall(r"\$\{?([A-Z_]+)", text))}, capture_output=True, text=True, timeout=20)
            self.assertEqual((r.returncode, r.stderr), (0, ""), text[:80])
        self.assertIn("pctl ingress", r.stdout)

    def test_what_a_removed_installation_left_is_started_again(self):
        """It said "Nothing is deployed yet" over the data of six environments, and nothing said that the ways in were off."""
        body = re.search(r"^kept_data\(\) \{.*?^\}$", SCRIPT.read_text(), re.M | re.S)[0]
        with tempfile.TemporaryDirectory() as d:
            etc, state, on = Path(d, "etc"), Path(d, "state"), Path(d, "on")

            def says() -> subprocess.CompletedProcess:
                return subprocess.run(["bash", "-euo", "pipefail", "-c", 'PRODUCT_NAME=Name; systemctl() { grep -qx "$3" "$ON"; }\n' + body
                                       + '\nkept_data /src "$1" "$2" || echo nothing', "x", str(etc), str(state)],
                                      capture_output=True, text=True, env={**os.environ, "ON": str(on)})
            on.write_text("")
            (etc / "keys" / "tunnel").mkdir(parents=True)
            (etc / "platform.toml").write_text("[platform]\ndirect_https = false\n")
            self.assertEqual(says().stdout, "nothing\n")                         # a first installation
            for app in ("shop/production", "shop/staging"):
                (state / "apps" / app).mkdir(parents=True)
                (state / "apps" / app / "active.json").write_text("{}")
            r = says()
            self.assertIn("with what was here before: 2 app environment(s)", r.stdout, r.stderr)
            self.assertIn("2. Automation, if it is off:\n     cd /src && sudo ./install.sh --finish", r.stdout)
            self.assertNotIn("way in", r.stdout)
            (etc / "platform.toml").write_text("[platform]\n  direct_https=true   # x\n")
            (etc / "keys" / "tunnel" / "token").write_text("t")
            (etc / "keys" / "wg").mkdir()
            (etc / "keys" / "wg" / "paas-wg.conf").write_text("[Interface]\n")
            out = says().stdout
            for line in ("sudo pctl ingress --apply", "sudo systemctl enable --now paas-tunnel.service", "sudo pctl access enable", "3. Automation"):
                self.assertIn(line, out)
            on.write_text("paas-tunnel.service\npaas-ingress.service\npaas-wg.service\n")
            self.assertNotIn("way in", says().stdout)

    @staticmethod
    def preflight(route: str, daemon: Path, docker: str | None, held: Path | None = None, more: dict | None = None, **env) -> list[str]:
        """What host/preflight.sh says on a server with these routes, whose `docker` is this shell code (None: it has none) and holds this."""
        with tempfile.TemporaryDirectory() as d:
            if daemon == Path(os.devnull):                 # nobody's settings; and never this machine's own Docker
                daemon = Path(d, "daemon.json")
                daemon.write_text(json.dumps({"data-root": str(held or Path(d, "docker"))}))
            tools = {"ip": f"echo '{route}'", "curl": "echo 200", "timedatectl": "echo yes", **({"docker": docker} if docker is not None else {}), **(more or {})}
            for name, body in tools.items():
                Path(d, name).write_text(f"#!/bin/sh\n{body}\n")
                Path(d, name).chmod(0o755)
            for tool in (p for b in ("/usr/bin", "/bin", "/usr/sbin", "/sbin") if Path(b).is_dir() for p in Path(b).iterdir()):
                if tool.name != "docker" and not os.path.lexists(Path(d, tool.name)):      # this machine's, but for its Docker
                    Path(d, tool.name).symlink_to(tool)
            r = subprocess.run(["bash", str(ROOT / "host" / "preflight.sh")], capture_output=True, text=True,
                               env={**os.environ, "PATH": d, "PAAS_DOCKER_DAEMON": str(daemon),
                                    "PAAS_PREFLIGHT_PCTL": f"{d}/no-pctl", "APT_LOCKS": f"{d}/no-lock", **env})   # whatever this machine has
        return r.stdout.splitlines()

    @asroot.needed("the check before an installation goes on for root only")
    def test_the_check_names_what_the_firewall_will_close(self):
        serves = {"ss": "echo 'tcp LISTEN 0 511 0.0.0.0:8443 0.0.0.0:* users:((\"nginx\",pid=7,fd=6))'"}
        for ufw, installer, there in (("inactive", "1", True), ("active", "1", False), ("inactive", "0", False)):
            said = self.preflight("", Path(os.devnull), None, more={**serves, "ufw": f"echo Status: {ufw}"}, PAAS_PREFLIGHT_INSTALLER=installer)
            self.assertEqual(sum("warn  with ufw on, these do not answer from outside any more: 8443/tcp (nginx)." in ln for ln in said), int(there), said)

    def test_ssh_that_hands_no_port_on(self):
        """AllowTcpForwarding no, as the guides for hardened servers have it: `ssh -L`, the installer's own way to the console, was refused by the server
        with "administratively prohibited", and nothing had said a word (R14-326)."""
        part = re.search(r"^forwards_nothing\(\) \{.*?^\}$", SCRIPT.read_text(), re.M | re.S)[0]
        with tempfile.TemporaryDirectory() as d:
            sshd = Path(d, "sshd")
            for says, account, hands_on in (("allowtcpforwarding yes", "", True), ("allowtcpforwarding local", "", True), ("allowtcpforwarding no", "", False),
                                            ("allowtcpforwarding remote", "", False), ("allowtcpforwarding yes\\ndisableforwarding yes", "", False),
                                            ("allowtcpforwarding no", "ada", True), ("", "", True)):
                with self.subTest(says=says, account=account):
                    sshd.write_text(f"#!/bin/bash\n[[ $3 == user=ada,* ]] && echo allowtcpforwarding yes || printf 'port 22\\n{says}\\nmaxsessions 2\\n'\n")
                    sshd.chmod(0o755)
                    env = {k: v for k, v in os.environ.items() if k != "SUDO_USER"} | {"PATH": f"{d}:{os.environ['PATH']}"} | ({"SUDO_USER": account} if account else {})
                    r = subprocess.run(["bash", "-euo", "pipefail", "-c", f". '{ROOT}/host/ssh-ports.sh'\n{part}\nforwards_nothing"], capture_output=True, text=True, env=env)
                    self.assertEqual((r.returncode, "Match User root\n         AllowTcpForwarding local\n" in r.stdout, bool(r.stdout)), (0, not hands_on, not hands_on), r.stderr)
        self.assertEqual(SCRIPT.read_text().count("REFUSED=$(forwards_nothing)"), SCRIPT.read_text().count("     ssh -L 7070:"), "said wherever that line is")
        for says, there in (("allowtcpforwarding no", 1), ("allowtcpforwarding yes", 0)):
            said = self.preflight("", Path(os.devnull), None, more={"sshd": f"echo {says}"})
            self.assertEqual(sum("warn  SSH hands no port on" in ln for ln in said), there, said)

    def test_a_server_that_lets_no_container_start(self):
        """`user.max_user_namespaces = 0`, of guides for servers without containers: the installation would have ended at its first container (R14-327)."""
        for limit, there in (("0", 1), ("64266", 0), ("", 0)):
            said = self.preflight("", Path(os.devnull), None, more={"sysctl": f'[ "$2" = user.max_user_namespaces ] && echo {limit} || echo 1'})
            self.assertEqual(sum("FAIL  user.max_user_namespaces is 0, so no container can start" in ln for ln in said), there, said)

    def test_a_port_of_ours_that_somebody_has(self):
        """The installation went ahead, said that it was done, and Bridge could not be opened; `pctl setup` ended with what Docker says of a pull."""
        def ss(*ports: int) -> dict:
            lines = [f'LISTEN 0 5 127.0.0.1:{n} 0.0.0.0:* users:(("node",pid=7,fd=6),("node",pid=8,fd=6))' for n in (22, *ports)]
            return {"ss": f"cat <<'E'\n{chr(10).join(lines)}\nE"}
        said = self.preflight("", Path(os.devnull), None, more=ss(7070, 5000, 8080))
        for line in ("  FAIL  port 8080 in use (node): the front door needs it on 127.0.0.1", "  FAIL  port 7070 in use (node): the console needs it on 127.0.0.1"):
            self.assertIn(line, said)
        self.assertEqual(sum(ln.startswith("  warn  port 5000 in use (node)") for ln in said), 1)
        said = self.preflight("", Path(os.devnull), None, more=ss())
        self.assertEqual([ln for ln in said if re.search(r"port \d+", ln) and "ssh" not in ln], [f"  ok    port {n} free" for n in (8080, 7070, 5000)])
        ours = "[ \"$1\" != ps ] || echo '127.0.0.1:5000->5000/tcp'"                       # an installation that was removed left its registry
        self.assertIn("  ok    port 5000 free", self.preflight("", Path(os.devnull), ours, more=ss(5000)))

    def test_the_console_starts_once_its_port_is_free(self):
        """It was enabled at the first try, so nothing started it at the second one either."""
        lines = re.search(r"^  for u in paas-console\.socket paas-console-public\.socket; do\n.*?^  done\n", (ROOT / "host/bootstrap.sh").read_text(), re.S | re.M)[0]
        for enabled, active, want in ((0, 0, []), (0, 3, ["paas-console.socket", "paas-console-public.socket"]), (1, 3, ["paas-console.socket", "paas-console-public.socket"])):
            told = f"systemctl() {{ case $1 in is-enabled) return {enabled} ;; is-active) return {active} ;; *) echo \"$@\" ;; esac; }}; bump() {{ :; }}"
            r = subprocess.run(["bash", "-c", f"set -euo pipefail\n{told}\n{lines}"], capture_output=True, text=True, timeout=30)
            self.assertEqual((r.returncode, r.stdout.splitlines()), (0, [f"enable -q --now {u}" for u in want]), r.stderr)

    def test_what_did_not_start_is_said(self):
        lines = re.search(r"^not_started\(\) \{.*?^\}\n", SCRIPT.read_text(), re.S | re.M)[0]
        for units, want in (("paas-console.socket loaded failed failed Bridge\npaas-x.path loaded failed failed X\n", "  warn  did not start: paas-console.socket paas-x.path. Why: systemctl status paas-console.socket\n"),
                            ("", "")):
            r = subprocess.run(["bash", "-c", f"set -euo pipefail; say() {{ echo \"$*\"; }}; systemctl() {{ printf '%s' '{units}'; }}\n{lines}\nnot_started"], capture_output=True, text=True, timeout=30)
            self.assertEqual((r.returncode, r.stdout), (0, want), r.stderr)
        self.assertEqual(len(re.findall(r"bootstrap\.sh\"(?:; not_started; \}|\nnot_started\n)", SCRIPT.read_text())), 2)

    def test_a_docker_that_is_too_old_is_refused_first(self):
        """Compose refuses a health check with a start interval on it: the proxy would not start, nor any app from a template."""
        for has, word in (("echo 24.0.9", "FAIL  Docker 24.0.9 is too old, 25 or newer"), ("echo 20.10.24+dfsg1", "FAIL  Docker 20.10.24"), ("echo 25.0.0", "warn  docker already installed (25.0.0)"),
                          ("echo 29.10.2", "warn  docker already installed (29.10.2)"), ("exit 1", "warn  docker already installed (it does not answer)"), (None, "ok    no existing docker")):
            with self.subTest(has):
                said = self.preflight("", Path(os.devnull), has and f'[ "$1" != version ] || {has}')
                self.assertEqual(sum(word in ln for ln in said), 1, "\n".join(said))

    def test_a_compose_that_is_too_old_is_refused_first(self):
        """The file of every app is read with an option of 2.35: with an older one the installation passed, and nothing could be deployed (R14-371)."""
        for has, bad in (("v2.24.7", "2.24.7"), ("2.34.0", "2.34.0"), ("1.29.2", "1.29.2"), ("2.35.0", ""), ("2.40.3+ds1-0ubuntu1~24.04.1", ""), ("5.8.1", ""), ("", "")):
            with self.subTest(has):
                said = "\n".join(self.preflight("", Path(os.devnull), f'[ "$1 $2" != "compose version" ] || echo "{has}"'))
                self.assertEqual("FAIL  Docker Compose" in said, bool(bad), said)
                self.assertIn(f"FAIL  Docker Compose {bad} is too old" if bad else "bootstrap will reuse it", said)

    def test_an_installation_that_was_removed_can_be_made_again(self):
        """host/uninstall.sh keeps Docker with the platform's settings, so Docker's bridges still hold its addresses."""
        def pools(route: str, daemon: Path, docker: bool = True, named: str = "") -> str:
            said = self.preflight(route, daemon, f'[ "$1 $2" != "network ls" ] || echo id; [ "$1 $2" != "network inspect" ] || echo "{named}"' if docker else None)
            return next(ln for ln in said if "address pools" in ln or "already routed" in ln)
        ours, other = ROOT / "host" / "files" / "docker-daemon.json", Path(os.devnull)
        bridge = "172.30.0.0/24 dev docker0 proto kernel scope link src 172.30.0.1 linkdown"
        self.assertIn("ok ", pools(bridge, ours))
        self.assertIn("ok    container address pools held by this server's Docker", pools(bridge.replace("30", "17"), other))      # with settings of its own
        self.assertIn("FAIL", pools(bridge.replace("30", "17").replace("docker0", "wg0"), other))
        self.assertIn("ok ", pools(bridge.replace("30", "17"), other, docker=False))        # what a removed Docker left (R14-65)
        self.assertIn("FAIL", pools("172.30.1.0/24 dev br-0a1b2c3d4e5f proto kernel ", other, docker=False))
        self.assertIn("FAIL", pools(bridge + "\n172.17.0.0/16 via 10.0.0.1 dev tun0 ", other, docker=False))
        self.assertIn("already routed: 172.30.0.0/16 via 10.0.0.1 dev tun0", pools("172.30.0.0/16 via 10.0.0.1 dev tun0 ", ours))    # somebody else's route
        # a bridge with a name of its own: the build network's, whose server refused every upgrade up to 0.26 (R14-140)
        built = f"{bridge}\n172.30.3.0/24 dev {builder.CTR_BRIDGE} proto kernel scope link src 172.30.3.1 linkdown"
        self.assertIn("ok ", pools(built, ours))
        self.assertIn("FAIL", pools(built.replace(builder.CTR_BRIDGE, "web0"), ours))
        self.assertIn("ok ", pools(built.replace(builder.CTR_BRIDGE, "web0"), ours, named="web0"))        # somebody's Compose project
        self.assertIn("FAIL", pools(built.replace(builder.CTR_BRIDGE, "web0"), ours, named="web1"))

        # `ip` writes line by line: a pipe into `grep -q` broke at the first hit, and that read as "no such route" (R14-141)
        def slowly(first: str) -> str:
            return f"'\nsleep 0.05\necho '".join([first, "10.0.0.0/8 dev eth1 ", "192.168.0.0/16 dev eth2 "])
        self.assertIn("FAIL", pools(slowly("172.30.0.0/16 via 10.0.0.1 dev tun0 "), ours))
        self.assertIn("FAIL", pools(slowly("172.17.0.0/16 via 10.0.0.1 dev tun0 "), other, docker=False))
        self.assertIn("ok ", pools(slowly("10.1.0.0/16 dev eth3 "), ours))

    def test_a_docker_with_things_of_its_owner_in_it(self):
        """An owner's site and database stopped and were out of sight after an installation that had said "this host is ready" (R14-314)."""
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)

            def container(name, running=False, again="no"):
                c = root / "containers" / (name + "0" * 20)
                c.mkdir(parents=True)
                (c / "config.v2.json").write_text(json.dumps({"Name": "/" + name, "State": {"Running": running}}))
                (c / "hostconfig.json").write_text(json.dumps({"RestartPolicy": {"Name": again}}))
            route = "172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1"
            self.assertFalse([ln for ln in self.preflight(route, Path(os.devnull), "echo 29.1.0", root) if "FAIL" in ln and ("ocker" in ln or "routed" in ln)])
            container("hello")
            said = self.preflight(route, Path(os.devnull), "echo 29.1.0", root)
            self.assertIn("  warn  the container hello, which ended, will be out of sight (docker rm, where it is not needed)", said)
            container("shop", again="unless-stopped")
            said = self.preflight(route, Path(os.devnull), "echo 29.1.0", root)
            bad = [ln for ln in said if "FAIL" in ln and ("ocker" in ln or "routed" in ln)]
            self.assertEqual(len(bad), 1, bad)                                  # one reason, and it is this one
            self.assertIn("things of your own on this server: the container shop. ", bad[0])
            ours = ROOT / "host" / "files" / "docker-daemon.json"               # an installation that is there, or was
            self.assertFalse([ln for ln in self.preflight(route, ours, "echo 29.1.0") if "FAIL" in ln and ("ocker" in ln or "routed" in ln)])

    def test_no_check_hangs_on_a_pipe_that_ends_early(self):
        """With `pipefail`, `program | grep -q x` is false when x is found and the program has more to write. `ip route` lost its
        answer one time in ten, and `journalctl` every time: ssh-access.sh never saw the key login it waits for."""
        early = re.compile(r"\b(ip|ss|ufw|journalctl|lsinitramfs|iptables|ip6tables|nft|find|ps|cat|git|docker (?:ps|images|(?:network|volume|image) ls)"
                           r"|systemctl list-\S+)\b[^|;&\n]*(?:\|[^|;&\n]*)*\|\s*(?:grep|egrep)\s+-\w*q")
        self.assertTrue(early.search("if ip route | grep -qE '^172'; then") and early.search("ss -Htln | awk '{print $4}' | grep -q 80"))
        scripts = [ROOT / "install.sh", ROOT / "get.sh", *(ROOT / "host").glob("*.sh")]
        self.assertGreater(len(scripts), 15)
        for f in scripts:
            for n, line in enumerate(f.read_text().splitlines(), 1):
                if not line.lstrip().startswith("#") and early.search(line) and not re.search(r"""\b(ba)?sh -c ['"]""", line):       # a shell of its own has no pipefail
                    self.fail(f"{f.name}:{n}: {line.strip()}")

    def test_supported_systems(self):
        """Ubuntu 24.04 and Debian 12 (docs/install.md); everything else is refused with what was found."""
        def check(os_release: str) -> tuple[int, str]:
            with tempfile.TemporaryDirectory() as d:
                Path(d, "os-release").write_text(os_release)
                r = subprocess.run(["bash", "-c", f'. {d}/os-release; . {ROOT}/host/os.sh; os_supported; echo "$? $(os_label)|$(os_docker_repo)|$(os_wanted)"'],
                                   capture_output=True, text=True)
                rc, rest = r.stdout.strip().split(" ", 1)
                return int(rc), rest
        rc, out = check('ID=ubuntu\nVERSION_ID="24.04"\nVERSION_CODENAME=noble\n')
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith("Ubuntu 24.04|https://download.docker.com/linux/ubuntu|"), out)
        rc, out = check('ID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n')
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith("Debian 12|https://download.docker.com/linux/debian|"), out)
        for other in ('ID=ubuntu\nVERSION_ID="22.04"\n', 'ID=debian\nVERSION_ID="13"\n', 'ID=fedora\nVERSION_ID=41\n', ""):
            rc, out = check(other)
            self.assertEqual(rc, 1, other)
            self.assertIn("Ubuntu 24.04 or Debian 12 is required (found", out)
        for script in ("install.sh", "host/bootstrap.sh", "host/preflight.sh"):     # one list, used everywhere
            text = (ROOT / script).read_text()
            self.assertIn("os.sh", text, script)
            self.assertNotIn("VERSION_ID == 24.04", text, script)

    def test_the_docker_that_is_there_stays(self):
        """docs/install.md: "its packages go on coming from where they came from". Up to 0.27 a server with Ubuntu's Docker lost it to Docker's own packages,
        and the installation ended at the file of Compose that both bring; an upgrade without PAAS_DOCKER_SOURCE=ubuntu did the same below running apps (R15-37)."""
        def ask(there, asked="", compose=True):
            with tempfile.TemporaryDirectory() as d:
                for name, body in (("dpkg-query", f'case " {there} " in *" ${{@: -1}} "*) printf "install ok installed" ;; *) echo "no packages found" >&2; exit 1 ;; esac'),
                                   ("docker", "exit " + ("0" if compose else "1"))):
                    Path(d, name).write_text(f"#!/bin/bash\n{body}\n")
                    Path(d, name).chmod(0o755)
                r = subprocess.run(["bash", "-c", f'set -euo pipefail; ID=ubuntu; . {ROOT}/host/os.sh; s=$(os_docker_source "$1") || {{ echo "$s"; exit 7; }}; echo "$s: $(os_docker_packages "$s")"',
                                    "-", asked], capture_output=True, text=True, env={**os.environ, "PATH": f"{d}:{os.environ['PATH']}"})
                return r.returncode, r.stdout.strip()
        new = "docker-ce docker-ce-cli containerd.io docker-compose-plugin"
        for case, want in (((("", "", False)), f"docker: {new}"), (("", "ubuntu", False), "ubuntu: docker.io docker-compose-v2"),
                           (("docker.io docker-compose-v2",), "ubuntu:"), (("docker.io docker-compose-v2", "ubuntu"), "ubuntu:"), (("docker.io", "", False), "ubuntu: docker-compose-v2"),
                           (("docker-ce docker-ce-cli containerd.io docker-compose-plugin",), "docker:"), (("docker-ce docker-ce-cli containerd.io", "", False), "docker: docker-compose-plugin"),
                           (("docker-ce docker-ce-cli containerd.io docker-compose-v2",), "docker:")):       # Compose of the other house does as well
            self.assertEqual(ask(*case), (0, want), case)
        for there, asked, whose in (("docker.io", "docker", "the Docker of its distribution"), ("docker-ce", "ubuntu", "Docker's own packages")):
            code, said = ask(there, asked)
            self.assertEqual(code, 7)
            self.assertIn(whose, said)
        text = (ROOT / "host/bootstrap.sh").read_text()
        self.assertIn('\napt_install $(os_docker_packages "$DOCKER_SOURCE")\n', text)
        self.assertNotRegex(text, r"(?m)^\s*apt_install (docker|containerd)")
        self.assertRegex(text, r"(?m)^install_file \"\$REPO_DIR/host/files/52paas-unattended-upgrades\"", "whichever Docker it is, its updates wait for the window")
        self.assertLess(text.index('DOCKER_SOURCE=$(os_docker_source "${PAAS_DOCKER_SOURCE:-}")'), text.index("apt_install sudo"))

    def test_bad_input_is_refused_before_anything_runs(self):
        for args, msg in ((("--domain", "bad domain"), "not a domain name"), (("--domain", "localhost"), "not a domain name"),
                          (("--domain", "a.b\"; rm -rf /"), "not a domain name"), (("--name", 'a"b'), "no quotes"),
                          (("--name", "x" * 61), "at most 60"), (("--wat",), "unknown option"), (("--domain",), "needs a value")):
            r = run(*args, "--print-config") if args[0] != "--domain" or len(args) > 1 else run(*args)
            self.assertNotEqual(r.returncode, 0, args)
            self.assertIn(msg, r.stderr, args)
            self.assertEqual(r.stdout, "", args)

    def test_a_name_is_never_interpolated_as_toml(self):
        r = run("--print-config", "--domain", "example.org", "--name", "x = 1 # [policy]")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(tomllib.loads(r.stdout)["platform"]["instance_name"], "x = 1 # [policy]")


class WhoeverCalls(unittest.TestCase):
    """`ufw status` says "Status: Aktiv" on a server that speaks German, and to a German who comes in by SSH, which hands their LANG on. The platform read
    "active": no installation and no upgrade went ahead, and every hour the audit said that the firewall is off (R14-322)."""

    UFW = 'case "${LC_ALL:-$LANG}" in C|C.*) l=en ;; *) l=de ;; esac; [ -z "$LANGUAGE" ] || l=$LANGUAGE; [ $l = en ] && echo "Status: active" || echo "Status: Aktiv"'

    def test_the_check_before_an_installation(self):
        for lang in ({"LANG": "de_DE.UTF-8"}, {"LC_ALL": "de_DE.UTF-8"}, {"LANG": "de_DE.UTF-8", "LANGUAGE": "de"}, {"LC_ALL": "C.UTF-8", "LANGUAGE": "de"}):
            said = TestInstall.preflight("", Path(os.devnull), None, more={"ufw": self.UFW}, **{"LC_ALL": "", "LANGUAGE": "", **lang})
            self.assertIn("  ok    ufw active", said, lang)

    def test_every_script_begins_alike(self):
        """In English, also those that compute: awk writes 0,25 for a German. With the sbin directories, which `su` on Debian leaves out: "FAIL  sshd config
        valid" was said of a server whose sshd was not found (R14-323). With files that the services can read, and with this server's own Docker (R14-329).
        The first lines of each are run for such a caller, and then asked what they are left with."""
        scripts = [SCRIPT, ROOT / "get.sh", *(f for f in sorted((ROOT / "host").glob("*.sh")) if f.read_text().startswith("#!"))]
        self.assertGreater(len(scripts), 12)
        parts = [f for f in (ROOT / "host").glob("*.sh") if f not in scripts]            # read by others: shellcheck in CI asks which shell they are for
        self.assertEqual([f.name for f in parts if f.read_text().splitlines()[0] != "# shellcheck shell=bash"], [])
        caller = {"LC_ALL": "de_DE.UTF-8", "LANG": "de_DE.UTF-8", "LANGUAGE": "de", "CDPATH": "/etc", "PATH": "/usr/bin:/bin", "HOME": "/nonexistent",
                  "DOCKER_HOST": "tcp://192.0.2.1:2375", "DOCKER_CONTEXT": "elsewhere"}
        ask = '\nprintf "%s|" "$LC_ALL" "${LANGUAGE-}" "${CDPATH-}" "$(umask)" "${DOCKER_HOST-}" "${DOCKER_CONTEXT-}" "$-" "$PATH"'
        for f in scripts:
            if f.name == "tools.sh":                      # a part of bootstrap.sh and of upgrade.sh, which have it
                continue
            first = [ln for ln in f.read_text().splitlines() if ln.strip() and not ln.startswith("#")][:3]
            r = subprocess.run(["bash", "-c", "umask 077\n" + "\n".join(first) + ask], env=caller, capture_output=True, text=True, timeout=20)
            self.assertEqual(r.returncode, 0, f"{f.name}: {r.stderr}")
            lang, language, cdpath, umask, host, context, flags, path = r.stdout.split("|")[:8]
            self.assertEqual((lang, language, cdpath, umask, host, context), ("C.UTF-8", "", "", "0022", "", "default"), f.name)
            self.assertLessEqual({"/usr/local/sbin", "/usr/sbin", "/sbin"}, set(path.split(":")), f.name)
            self.assertIn("u", flags, f"{f.name}: a variable nobody set is an error")

    DOCKER = 'for v in ${!DOCKER_@} ${!COMPOSE_@}; do [[ $v == DOCKER_CONFIG ]] || unset "$v"; done; export DOCKER_CONTEXT=default'

    def test_another_docker_does_not_count(self):
        """With DOCKER_HOST in root's shell the check before an installation and the removal looked at that Docker (R14-329)."""
        other = {"DOCKER_HOST": "unix:///run/user/1000/docker.sock", "DOCKER_CONTEXT": "hosting", "DOCKER_CONTENT_TRUST": "1", "COMPOSE_FILE": "/x", "COMPOSE_PROFILES": "all"}
        for env, want in ((other, ["DOCKER_CONTEXT=default"]), ({}, ["DOCKER_CONTEXT=default"]),
                          ({**other, "DOCKER_CONFIG": "/root/mine"}, ["DOCKER_CONFIG=/root/mine", "DOCKER_CONTEXT=default"])):
            r = subprocess.run(["bash", "-c", f"set -euo pipefail\n{self.DOCKER}\nenv"], capture_output=True, text=True, env={"PATH": os.environ["PATH"], **env})
            self.assertEqual(sorted(ln for ln in r.stdout.splitlines() if ln.startswith(("DOCKER", "COMPOSE"))), want, r.stderr)

    ROLE = """id -nGz -- "${SUDO_USER:-root}" 2>/dev/null | grep -qzxE 'paas-admin|sudo|admin|wheel' || unset SUDO_UID"""

    def test_an_account_that_sudo_knows_and_no_group(self):
        """On Google Cloud and on GitHub's runners the right to sudo is a file in /etc/sudoers.d. `pctl` goes by the account's groups and refused what
        bootstrap.sh asked of it: `sudo ./install.sh` ended half way with "'edge up' needs the admin role" (R14-366)."""
        import roles
        self.assertEqual(set(re.search(r"'([a-z|-]+)'", self.ROLE)[1].split("|")), {g for g, role in roles.GROUP_ROLE if role == "admin"})
        for name in ("install.sh", "host/bootstrap.sh", "host/upgrade.sh", "host/preflight.sh"):
            lines = [ln for ln in (ROOT / name).read_text().splitlines() if ln.strip() and not ln.startswith("#")]
            self.assertEqual(lines[3].split("      #")[0], self.ROLE, name)
        for name in ("install.sh", "host/upgrade.sh"):               # which read their own checkout, whoever cloned it (R14-368)
            self.assertIn("\ngit() { command git -c safe.directory='*' \"$@\"; }", (ROOT / name).read_text())
        part = re.search(r"^your_role\(\) \{.*?^\}$", SCRIPT.read_text(), re.M | re.S)[0]
        self.assertEqual(SCRIPT.read_text().count("/usr/local/sbin/pctl version || true\n"), len(re.findall(r"pctl version \|\| true\n +your_role|pctl version \|\| true\nyour_role", SCRIPT.read_text())))
        with tempfile.TemporaryDirectory() as d:
            who = Path(d, "id")
            who.write_text("#!/bin/bash\n[[ $* == '-nGz -- ada' ]] && printf '%s\\0' $GROUPS_OF_ADA || exit 1\n")
            who.chmod(0o755)
            for groups, stays in (("ada adm sudo", True), ("paas-admin", True), ("wheel ada", True), ("ada adm docker google-sudoers", False),
                                  ("ada paas-ops", False), ("ada sudo-rs not-sudo", False)):
                with self.subTest(groups=groups):
                    env = {"PATH": f"{d}:{os.environ['PATH']}", "SUDO_USER": "ada", "SUDO_UID": "1001", "GROUPS_OF_ADA": groups}
                    r = subprocess.run(["bash", "-c", f"set -euo pipefail\n{self.ROLE}\necho ${{SUDO_UID:-none}}\n{part}\nyour_role"], capture_output=True, text=True, env=env)
                    self.assertEqual((r.returncode, r.stdout.splitlines()[0]), (0, "1001" if stays else "none"), r.stderr)
                    self.assertEqual("sudo usermod -aG paas-admin ada" in r.stdout, not stays)
                    said = TestInstall.preflight("", Path(os.devnull), None, more={"id": f'exec {who} "$@"'}, **{k: v for k, v in env.items() if k != "PATH"})
                    self.assertEqual(sum("warn  ada may use sudo, but is in none of the groups" in ln for ln in said), 0 if stays else 1, said)
            r = subprocess.run(["bash", "-c", f"set -euo pipefail\n{self.ROLE}\n{part}\nyour_role"], capture_output=True, text=True, env={"PATH": os.environ["PATH"]})
            self.assertEqual((r.returncode, r.stdout), (0, ""), "root itself")

    def test_a_shell_with_a_cdpath(self):
        """`cd` prints where it went then: "run this from a checkout of the repository", said from one (R14-323)."""
        r = subprocess.run(["bash", f"{ROOT.name}/install.sh", "--name", 'a"b', "--print-config"], cwd=ROOT.parent, capture_output=True, text=True, timeout=60,
                           env={**os.environ, "CDPATH": str(ROOT.parent)})
        self.assertIn("--name", r.stderr)
        self.assertNotIn("run this from a checkout", r.stderr)

    def test_sudo_is_there_before_its_rules_are_checked(self):
        """Debian's installer leaves it out where root has a password, and an installation ended half way at "sudoers file invalid" (R14-324)."""
        text = (ROOT / "host/bootstrap.sh").read_text()
        self.assertLess(re.search(r"^apt_install [^#\n]*\bsudo\b", text, re.M).end(), text.index("visudo -cqf"))


class AptIsTaken(unittest.TestCase):
    """The system's own daily update holds apt's and dpkg's locks for minutes. They are fcntl locks: the check asked flock(1), which sees nothing of
    them, said "package manager idle", and the installation ended at its first package (R14-321)."""

    HOLD = "import fcntl, sys; f = open(sys.argv[1], 'r+b'); fcntl.lockf(f, fcntl.LOCK_EX); print('held', flush=True); sys.stdin.read()"

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d = Path(d.name)
        self.locks = [self.d / n for n in ("lock-frontend", "dpkg", "lists", "archives")]
        for f in self.locks[:3]:                      # the fourth is not there: a server on which nothing was ever installed
            f.write_bytes(b"")

    def hold(self, which: int) -> subprocess.Popen:
        h = subprocess.Popen([sys.executable, "-I", "-c", self.HOLD, str(self.locks[which])], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.addCleanup(self.free, h)
        self.assertEqual(h.stdout.readline(), b"held\n")
        return h

    @staticmethod
    def free(h: subprocess.Popen) -> None:
        h.stdin.close()
        h.wait(30)
        h.stdout.close()

    def sh(self, code: str, **env) -> subprocess.CompletedProcess:
        return subprocess.run(["bash", "-c", f"set -euo pipefail; . '{ROOT}/host/os.sh'; {code}"], capture_output=True, text=True, timeout=60,
                              stdin=subprocess.DEVNULL, env={**os.environ, "APT_LOCKS": " ".join(map(str, self.locks)), **env})

    def test_who_holds_a_lock_is_named(self):
        r = self.sh("apt_idle 0")
        self.assertEqual((r.returncode, r.stdout), (0, ""), r.stderr)
        for which in range(3):
            h = self.hold(which)
            r = self.sh("apt_idle 0")
            self.assertEqual((r.returncode, r.stdout.strip()), (1, f"{Path(f'/proc/{h.pid}/comm').read_text().strip()} (process {h.pid})"), r.stderr)
            self.free(h)
        self.assertEqual(self.sh("apt_idle 0").returncode, 0)
        # the lock of apt's lists is the one that no option of apt-get waits for
        self.assertEqual(self.sh("echo $APT_LOCKS", APT_LOCKS="").stdout.split(),
                         ["/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/apt/lists/lock", "/var/cache/apt/archives/lock"])

    def test_it_waits_as_long_as_it_was_told(self):
        h = self.hold(1)
        threading.Timer(0.5, h.stdin.close).start()
        r = self.sh("apt_idle 30")
        self.assertEqual((r.returncode, r.stdout), (0, ""), r.stderr)

    def test_the_check_before_an_installation(self):
        env = {"APT_LOCKS": " ".join(map(str, self.locks)), "APT_WAIT": "0"}
        self.assertIn("  ok    package manager idle", TestInstall.preflight("", Path(os.devnull), None, **env))
        h = self.hold(0)
        said = TestInstall.preflight("", Path(os.devnull), None, **env)
        self.assertEqual([ln[:29] for ln in said if "package manager" in ln or "dpkg" in ln], ["  FAIL  package manager busy:"], said)
        self.assertIn(f" (process {h.pid}). Run this again when it has ended\n", "\n".join(said) + "\n")
        there = self.d / "pctl"                                         # an upgrade needs a package once in many releases: it is not refused for this
        there.write_text("")
        there.chmod(0o755)
        text = (ROOT / "host/preflight.sh").read_text().replace("/etc/paas/platform.toml", str(there))
        lines = re.search(r"^INSTALLED=0; .*\n", text, re.M)[0] + re.search(r"^who=\$\(apt_idle 0\).*?^else bad .*?\n", text, re.S | re.M)[0]
        r = self.sh(f"ok() {{ :; }}; bad() {{ echo bad; }}; warn() {{ echo \"$*\"; }}; chk() {{ echo dpkg; }}; {lines}", PAAS_PREFLIGHT_PCTL=str(there), APT_WAIT="0")
        self.assertRegex(r.stdout, rf"^package manager busy: \S+ \(process {h.pid}\)\n$", r.stderr)
        self.assertEqual(r.stderr, "")

    def apt(self, *answers: str) -> Path:
        """An apt-get that does this at its first, second and third call; the last of them from then on."""
        did = self.d / "did"
        cases = "\n".join(f"{i}) {a} ;;" for i, a in enumerate(answers[:-1], 1))
        (self.d / "apt-get").write_text(f"#!/bin/bash\necho \"$*\" >> {did}\ncase $(wc -l < {did}) in\n{cases}\n*) {answers[-1]} ;;\nesac\n")
        (self.d / "apt-get").chmod(0o755)
        return did

    def test_an_installation_waits_for_an_update_that_runs(self):
        h, did = self.hold(2), self.apt(f". '{ROOT}/host/os.sh'; apt_idle 0 >&2 || exit 100")
        threading.Timer(0.5, h.stdin.close).start()
        r = self.sh("apt_get update -qq", PATH=f"{self.d}:{os.environ['PATH']}")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertRegex(r.stderr, rf"^waiting for \S+ \(process {h.pid}\), which has the package manager\n$")
        self.assertEqual(did.read_text(), "-o DPkg::Lock::Timeout=60 update -qq\n")

    def test_one_that_came_in_between_is_waited_for_as_well(self):
        came = (f"coproc {sys.executable} -I -c \"import fcntl, os, time; f = open('{self.locks[2]}', 'r+b'); fcntl.lockf(f, fcntl.LOCK_EX); print('held', flush=True); "
                "os.close(1); time.sleep(1.5)\"; read -r _ <&\"${COPROC[0]}\"; exit 100")
        did = self.apt(came, "exit 0")
        r = self.sh("apt_get install -y x", PATH=f"{self.d}:{os.environ['PATH']}")
        self.assertEqual((r.returncode, len(did.read_text().splitlines())), (0, 2), r.stderr)

    def test_what_is_no_lock_fails_at_once(self):
        did = self.apt("exit 100")
        r = self.sh("apt_get install -y x", PATH=f"{self.d}:{os.environ['PATH']}")
        self.assertEqual((r.returncode, r.stderr, did.read_text()), (100, "", "-o DPkg::Lock::Timeout=60 install -y x\n"))

    def test_no_installing_script_asks_apt_without_it(self):
        for script in ("install.sh", "host/bootstrap.sh", "host/preflight.sh"):
            plain = [ln.strip() for ln in (ROOT / script).read_text().splitlines()
                     if re.search(r"(^|[;&|({]\s*|\s)apt(-get)? (update|install|remove|purge)", ln.split(" #")[0]) and not re.search(r'(bad|warn|die|echo) "', ln)]
            self.assertEqual(plain, [], script)
        for script in ("host/uninstall.sh", "host/maintenance.sh"):        # one call each that has to come through
            self.assertRegex((ROOT / script).read_text(), r"apt-get [^\n]*-o DPkg::Lock::Timeout=300 [^\n]*\"\$\{(packages|PKGS)\[@\]\}\"", script)


if __name__ == "__main__":
    unittest.main()
