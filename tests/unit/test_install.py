"""install.sh: the parts that can be checked without a host - options, input checks and the configuration it
writes on a first install. The system steps are host/preflight.sh and host/bootstrap.sh, covered by the VM runs."""
import os
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "install.sh"
TEMPLATE = ROOT / "host" / "files" / "platform.production.toml"


def run(*args: str, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True, stdin=subprocess.DEVNULL, env=env)


def fake_sshd(d: str, ports: list[int]) -> dict:
    """PATH with an `sshd -T` that reports these ports and a systemctl that knows no ssh.socket."""
    Path(d, "sshd").write_text("#!/bin/sh\n" + "".join(f"echo port {p}\n" for p in ports) + "echo addressfamily any\n")
    Path(d, "systemctl").write_text("#!/bin/sh\nexit 3\n")
    for f in ("sshd", "systemctl"):
        Path(d, f).chmod(0o755)
    return {**os.environ, "PATH": f"{d}:{os.environ['PATH']}"}


class TestInstall(unittest.TestCase):
    def test_syntax(self):
        self.assertEqual(subprocess.run(["bash", "-n", str(SCRIPT)]).returncode, 0)

    def test_help_lists_every_option_and_nothing_else(self):
        r = run("--help")
        self.assertEqual(r.returncode, 0, r.stderr)
        for opt in ("--domain", "--name", "--yes", "--no-harden", "--check", "--finish", "--print-config", "--upgrade"):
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


if __name__ == "__main__":
    unittest.main()
