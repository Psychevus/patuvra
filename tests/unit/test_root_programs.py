"""Every program pctl starts by name, with what it reads besides its arguments, reviewed (B-ENV).

R11-14 found that root's units had the broker's state tree as HOME: ufw (Python), curl, rsync and git then read
files the broker had planted there. Since 0.23 every root unit and every root call Bridge asks for has
HOME=/var/lib/paas-home (root's, 0700) and PYTHONNOUSERSITE=1 (tests/unit/test_root_home.py), and the units'
variables are a reviewed list (tests/unit/test_entrypoints.py). What each other program reads was covered by that
home being root's, not each by a test. This test lists every program started from a literal argument list in
pctl/*.py (run, subprocess.run, Popen, check_output, sandboxed, ...) and requires each one in REVIEWED with what it
reads and why none of it is the broker's to write; a new program fails the test until someone has looked at it, and
a program no longer started fails it too, so the table stays true. Argument lists built at run time (126 calls:
docker and compose commands assembled from parts, a binary named by a variable) start one of these programs or a
platform binary; they are not counted here.

An operator's own shell (sudo with HOME=/root, or -E) is outside this: what root runs from the units is.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CALLS = {"run", "Popen", "check_output", "check_call", "call", "sandboxed", "_run"}

HOME = ("in root's units and root calls HOME is /var/lib/paas-home (0700, root's: R11-14), so these files are root's or "
        "absent")
NONE = "reads no configuration of its own: its arguments, the files they name and standard input"
SYS = "its configuration is below /etc or /var/lib of the host (root's; the broker's unit cannot write there)"

REVIEWED = {
    "age": NONE + " (identities and recipients are given on the command line or as files root keeps)",
    "age-keygen": NONE,
    "apparmor_parser": SYS + " (/etc/apparmor/parser.conf); the profile is written by root in /etc/apparmor.d",
    "apt-config": SYS + " (/etc/apt; APT_CONFIG is not among the units' variables)",
    "apt-get": SYS + " (/etc/apt; APT_CONFIG is not among the units' variables)",
    "certbot": SYS + " (/etc/letsencrypt/cli.ini) and ~/.config/letsencrypt/cli.ini: " + HOME,
    "cloud-localds": NONE + " (the build VM's seed, from files root wrote in its own fresh directory, builder._fresh)",
    "cloudflared": "--version only (crypto posture): prints and exits before reading a configuration",
    "cp": NONE,
    "curl": "~/.curlrc is never read: every call starts with -q (R11-14, checked below); proxy variables are not among "
            "the units' variables",
    "debconf-show": SYS + " (/var/cache/debconf)",
    "dig": "~/.digrc: " + HOME + "; /etc/resolv.conf (root's)",
    "docker": "its client configuration comes from DOCKER_CONFIG=/etc/paas/docker, which every root unit and root call "
              "sets (root's directory); otherwise ~/.docker: " + HOME + "; DOCKER_HOST is not among the units' variables",
    "dpkg-query": SYS + " (/var/lib/dpkg)",
    "du": NONE,
    "git": "~/.gitconfig and ~/.config/git: root's git runs with its own home beside the state tree (gittrust, R8-11) "
           "and never in a repository the broker writes; /etc/gitconfig is root's",
    "gpgv": "--keyring names root's keyring for the cloud image's checksums; ~/.gnupg: " + HOME,
    "ip": NONE,
    "ip6tables": NONE,
    "iptables": NONE + " (-S alone: it prints a chain)",
    "journalctl": SYS + " (the journal; SYSTEMD_* variables are not among the units' variables)",
    "nft": NONE + " (the rule set is passed on standard input or as a file root wrote)",
    "nsenter": NONE + " (--net alone: this server's own python, with -I -S, asks from a container's network and sees none of its files)",
    "openssl": "OPENSSL_CONF is not among the units' variables; /usr/lib/ssl/openssl.cnf is root's; ~/.rnd: " + HOME,
    "ping": NONE,
    "qemu-img": NONE,
    "qrencode": NONE,
    "restic": "its repository and password come from backup.env (root's, hidden from the broker: R10-5) passed as "
              "its environment; its cache is ~/.cache/restic: " + HOME,
    "rsync": "~/.popt: " + HOME + " (R11-14); its remote shell is the ssh command root builds",
    "sfdisk": NONE,
    "ss": NONE,
    "sync": NONE,
    "ssh": "~/.ssh/config and known hosts: " + HOME + "; the standby's and the build VM's calls name their key and "
           "known_hosts file (root's) and the build VM's passes -F /dev/null; /etc/ssh/ssh_config is root's",
    "ssh-keygen": NONE + " (keys root writes in its own key directories)",
    "ssh-keyscan": NONE + " (the host keys a repository's server presents, shown for an admin to compare)",
    "sshd": "-T only (crypto posture): prints the effective configuration of /etc/ssh/sshd_config, root's",
    "timedatectl": "show asks systemd-timedated whether a time server confirmed the clock; no configuration of its own",
    "systemctl": "talks to the service manager; SYSTEMD_* variables are not among the units' variables",
    "systemd-detect-virt": NONE,
    "systemd-run": "the transient root unit's properties and environment are given in full (rootcall.unit_argv), and "
                   "host control allows only root's home (hostctl.ROOT_SETENV)",
    "ufw": SYS + " (/etc/ufw, /etc/default/ufw); it is Python: PYTHONNOUSERSITE=1 and " + HOME + " (R11-14)",
    "useradd": SYS + " (/etc/login.defs, /etc/default/useradd)",
    "wg": NONE + " (/etc/wireguard is root's; WG_* variables are not among the units' variables)",
}


def programs() -> dict[str, list[str]]:
    """{program: [file:line, ...]} for every literal argument list given to a run-like call in pctl/*.py."""
    out: dict[str, list[str]] = {}
    for f in sorted((ROOT / "pctl").glob("*.py")):
        for node in ast.walk(ast.parse(f.read_text())):
            if not isinstance(node, ast.Call) or not node.args or not isinstance(node.args[0], ast.List):
                continue
            fn = node.func
            name = fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else None
            first = node.args[0].elts[0] if node.args[0].elts else None
            if name in CALLS and isinstance(first, ast.Constant) and isinstance(first.value, str):
                out.setdefault(first.value, []).append(f"{f.name}:{node.lineno}")
    return out


def literal_lists(prog: str) -> list[tuple[str, list]]:
    """Every literal list in pctl/*.py that starts with prog (wherever it is passed), with its constant items."""
    out = []
    for f in sorted((ROOT / "pctl").glob("*.py")):
        for node in ast.walk(ast.parse(f.read_text())):
            if isinstance(node, ast.List) and node.elts and isinstance(node.elts[0], ast.Constant) \
                    and node.elts[0].value == prog:
                out.append((f"{f.name}:{node.lineno}",
                            [e.value if isinstance(e, ast.Constant) else None for e in node.elts]))
    return out


class RootPrograms(unittest.TestCase):
    def test_every_program_pctl_starts_is_reviewed(self):
        found = programs()
        new = {k: v for k, v in found.items() if k not in REVIEWED}
        self.assertFalse(new, "a program pctl starts by name is not reviewed for what it reads besides its arguments "
                              "(its configuration files, $HOME, variables): add it to REVIEWED with why none of it is "
                              f"the broker's to write: {new}")

    def test_the_table_has_no_program_pctl_no_longer_starts(self):
        self.assertEqual(sorted(set(REVIEWED) - set(programs())), [])

    def test_the_search_finds_what_it_should(self):
        found = programs()                  # a broken search would pass the first test for the wrong reason
        self.assertGreaterEqual(len(found), 35)
        for prog in ("docker", "restic", "systemctl", "git", "age", "ufw", "curl"):
            self.assertIn(prog, found)

    def test_curl_never_reads_a_curlrc(self):
        for where, items in literal_lists("curl"):
            self.assertEqual(items[1:2], ["-q"], f"{where}: curl without -q first reads ~/.curlrc (R11-14)")

    def test_cloudflared_and_sshd_are_only_asked_for_their_version_and_configuration(self):
        for prog, allowed in (("cloudflared", (["--version"],)), ("sshd", (["-T"],))):
            for where, items in literal_lists(prog):
                self.assertIn(items[1:], [list(a) for a in allowed], f"{where}: {prog} {items[1:]}")


if __name__ == "__main__":
    unittest.main()
