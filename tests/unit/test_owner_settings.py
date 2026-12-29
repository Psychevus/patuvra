"""What this server's owner has set stays, at the installation and at every upgrade (host/bootstrap.sh, pctl/dockerconf.py; R14-313 to R14-315).

The script's own lines, with /etc in a directory of the test and the system's programs as small ones that write down what they were asked."""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import dockerconf  # noqa: E402

BOOT = (ROOT / "host" / "bootstrap.sh").read_text()
OURS = (ROOT / "host" / "files" / "docker-daemon.json").read_text()
REPO = "https://download.docker.com/linux/ubuntu"
MINE = f"Types: deb\nURIs: {REPO}\nSuites: noble\nComponents: stable\nSigned-By: /etc/apt/keyrings/docker.asc\n"
OLD = f"deb [arch=amd64 signed-by=/usr/share/keyrings/docker-archive-keyring.gpg] {REPO} noble stable\n"
AUDITD = "log_file = /var/log/audit/audit.log\nmax_log_file = 8\nnum_logs = 5\nmax_log_file_action = ROTATE\n"


def part(begin: str, end: str) -> str:
    """The script's lines from this one to that one, both with them."""
    m = re.search(rf"^{re.escape(begin)}.*?^{re.escape(end)}\n", BOOT, re.S | re.M)
    assert m, begin
    return m[0]


class Lines(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        for x in ("bin", "etc/apt/sources.list.d", "etc/apt/keyrings", "etc/apt/apt.conf.d", "etc/audit", "etc/systemd/journald.conf.d"):
            (self.d / x).mkdir(parents=True)
        for name, body in (("apt-get", ""), ("systemctl", ""), ("pkill", ""), ("curl", 'echo key > "$4"\n'),
                           ("gpg", "echo pub:-:4096:1:1:1:::::::\necho fpr:::::::::9DC858229FC7DD38854AE2D88D81803C0EBFCD88:\n"),
                           ("apt-config", 'cat "$D"/etc/apt/apt.conf.d/* 2>/dev/null\n')):
            f = self.d / "bin" / name
            f.write_text(f'#!/bin/sh\necho "{name} $*" >> "$D/asked"\n{body}')
            f.chmod(0o755)

    def at(self, path: str, text: str | None = None) -> str | None:
        f = self.d / "etc" / path
        if text is not None:
            f.write_text(text)
        return f.read_text() if f.exists() else None

    def runs(self, *lines: str, **env) -> str:
        """These lines of the script, as root runs them; what they said they changed."""
        head = part("install_file() {", "}").replace("/etc/", f"{self.d}/etc/")
        text = "\n".join(["set -euo pipefail", f"REPO_DIR={ROOT}", "CHANGED=0; log() { :; }; bump() { echo \"$*\"; }; apt_install() { :; }",
                          "ID=ubuntu VERSION_CODENAME=noble DOCKER_SOURCE=docker", f"os_docker_repo() {{ echo {REPO}; }}",
                          "DOCKER_GPG_FPR=9DC858229FC7DD38854AE2D88D81803C0EBFCD88", *(f"{k}={v}" for k, v in env.items()), head, *lines])
        text = re.sub(r"(?<![\w}])/etc/", f"{self.d}/etc/", text).replace("Signed-By: " + f"{self.d}/etc", "Signed-By: /etc")
        r = subprocess.run(["bash", "-c", text], capture_output=True, text=True, timeout=30,
                           env={**os.environ, "PATH": f"{self.d}/bin:{os.environ['PATH']}", "D": str(self.d)})
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.replace(str(self.d), "")

    def asked(self) -> list[str]:
        f = self.d / "asked"
        return f.read_text().splitlines() if f.exists() else []

    def docker(self) -> str:
        first = part("own=/etc/apt/sources.list.d/docker.sources", "fi")
        then = part("if [[ $DOCKER_SOURCE == docker ]]; then\n  if [[ -z $named", "else").rsplit("else", 1)[0].replace(
            'install_file "$REPO_DIR/host/files/52paas-unattended-upgrades" /etc/apt/apt.conf.d/52paas-unattended-upgrades || true', ":") + "fi"
        return self.runs(first, then)

    def test_what_the_owner_runs_in_docker_stops_it_first(self):
        ask = part("said=$(python3 -I", '  || { echo "[bootstrap] ${said:-what Docker holds on this server cannot be read}" >&2; exit 1; }')
        self.assertLess(BOOT.index(ask), BOOT.index("apt_install() {"))
        (self.d / "etc/docker").mkdir()
        self.at("docker/daemon.json", json.dumps({"data-root": f"{self.d}/data"}))
        self.runs(ask)                                                      # nothing there: it goes on
        c = self.d / "data/containers/0a1b"
        c.mkdir(parents=True)
        (c / "config.v2.json").write_text('{"Name": "/shop", "State": {"Running": true}}')
        (c / "hostconfig.json").write_text("{}")
        with self.assertRaisesRegex(AssertionError, r"\[bootstrap\] Docker holds things of your own on this server: the container shop\."):
            self.runs(ask)

    def test_dockers_repository_is_written_where_nobody_has_it(self):
        said = self.docker()
        self.assertEqual(self.at("apt/sources.list.d/docker.sources"), MINE)
        self.assertEqual((self.at("apt/keyrings/docker.asc"), said.count("changed") + len(said.splitlines())), ("key\n", 2))
        self.assertEqual(self.docker(), "")                                         # a second run changes nothing

    def test_the_owners_entry_for_it_is_the_only_one(self):
        """apt: "Conflicting values set for option Signed-By", and then it reads none of its lists."""
        for name, text in (("docker.list", OLD), ("docker-ce.sources", MINE.replace("keyrings/docker.asc", "keyrings/docker.gpg")), ("docker.list", OLD.replace(
                "/usr/share/keyrings/docker-archive-keyring.gpg", "/etc/apt/keyrings/docker.asc"))):
            for had in (None, MINE):                                                # an installation up to 0.26 had written ours beside it
                with self.subTest(name, had=bool(had)):
                    for f in (self.d / "etc/apt/sources.list.d").iterdir():
                        f.unlink()
                    self.at(f"apt/sources.list.d/{name}", text)
                    if had:
                        self.at("apt/sources.list.d/docker.sources", had)
                    said = self.docker()
                    self.assertEqual(self.at("apt/sources.list.d/docker.sources"), None)
                    self.assertEqual(self.at(f"apt/sources.list.d/{name}"), text)
                    self.assertEqual(said, "" if not had else "removed /etc/apt/sources.list.d/docker.sources: /etc/apt/sources.list.d/"
                                                              f"{name} has Docker's repository already\n")
        self.assertIsNone(self.at("apt/keyrings/docker.asc"))

    def test_an_entry_that_is_switched_off_does_not_count(self):
        self.at("apt/sources.list.d/docker.list", "# " + OLD)
        self.at("apt/sources.list.d/docker-ce.sources", "Enabled: no\n" + MINE)
        self.docker()
        self.assertEqual(self.at("apt/sources.list.d/docker.sources"), MINE)

    def test_a_second_entry_that_somebody_changed_stays(self):
        self.at("apt/sources.list.d/docker.list", OLD)
        self.at("apt/sources.list.d/docker.sources", MINE + "Architectures: amd64\n")
        self.assertEqual(self.docker(), "")
        self.assertEqual(self.at("apt/sources.list.d/docker.sources"), MINE + "Architectures: amd64\n")

    def test_the_repair_comes_before_the_first_package(self):
        self.assertLess(BOOT.index('named=$(python3 -I'), BOOT.index("\napt_install "))
        self.assertLess(BOOT.index('dockerconf.py" beside'), BOOT.index("\napt_install "))

    def test_an_update_starts_none_of_the_platforms_services_anew(self):
        """needrestart, which Ubuntu Server has, starts whatever uses a library that was replaced anew, at once: the front door with the requests on
        their way, and the Docker guard with a dump, a job or a deploy going through it (R14-330). The file is read as needrestart reads it."""
        units = sorted(u.name for u in (ROOT / "host/systemd").glob("paas-*.service"))
        self.assertIn("paas-routes.service", units)
        ask = ("our %nrconf = (override_rc => {qr(^docker) => 0}); eval do { local $/; <STDIN> }; die $@ if $@; "
               "for my $u (@ARGV) { print \"$u\\n\" unless grep { $u =~ /$_/ && !$nrconf{override_rc}{$_} } keys %{$nrconf{override_rc}} }")
        r = subprocess.run(["perl", "-w", "-e", ask, *units, "docker.service", "nginx.service"], capture_output=True, text=True, timeout=60,
                           input=(ROOT / "host/files/needrestart-paas.conf").read_text())
        self.assertEqual((r.stdout.split(), r.stderr), (["paas-routes.service", "nginx.service"], ""))
        line = next(ln for ln in BOOT.splitlines() if "needrestart-paas.conf" in ln)
        self.assertLess(BOOT.index(line), BOOT.index("\napt_install "))              # an installation is an update as well, and a new server gets needrestart later
        self.assertIn("/etc/needrestart/conf.d/paas.conf", self.runs(line))
        self.assertEqual(self.runs(line), "")

    def test_updates_that_somebody_has_set_stay_so(self):
        lines = part("if [[ $ID == debian ]]; then\n  apt_install unattended-upgrades", "fi")
        self.assertEqual(self.runs(lines), "")                                       # Ubuntu has them
        self.assertIn("20auto-upgrades", self.runs(lines, ID="debian"))
        self.assertIn('APT::Periodic::Unattended-Upgrade "1";', self.at("apt/apt.conf.d/20auto-upgrades"))
        for own in ('APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "0";\n', 'APT::Periodic::Unattended-Upgrade "3";\n'):
            self.at("apt/apt.conf.d/20auto-upgrades", own)
            self.assertEqual(self.runs(lines, ID="debian"), "")
            self.assertEqual(self.at("apt/apt.conf.d/20auto-upgrades"), own)
        ours = re.sub(r"^\s*//.*$", "", (ROOT / "host/files/52paas-unattended-upgrades").read_text(), flags=re.M)
        self.assertIn("Package-Blacklist", ours)                                     # it is read after the owner's 50unattended-upgrades
        self.assertNotIn("Automatic-Reboot", ours)

    def test_how_much_of_the_audit_trail_is_kept(self):
        lines = part("  if grep -q '^num_logs = 5$'", "  fi")
        self.at("audit/auditd.conf", AUDITD)
        self.assertIn("50 MB x 20 logs", self.runs(lines))
        self.assertEqual(self.at("audit/auditd.conf"), AUDITD.replace("= 8", "= 50").replace("= 5\n", "= 20\n"))
        self.assertEqual(self.runs(lines), "")
        for own in (AUDITD.replace("num_logs = 5", "num_logs = 99"), AUDITD.replace("max_log_file = 8", "max_log_file = 200"),
                    AUDITD.replace("= 8", "= 100").replace("= 5\n", "= 99\n")):
            self.at("audit/auditd.conf", own)
            self.assertEqual((self.runs(lines), self.at("audit/auditd.conf")), ("", own))

    def test_how_long_the_journal_is_kept(self):
        lines = part('src=$(mktemp); cp "$REPO_DIR/host/files/journald-paas.conf" "$src"', 'rm -f "$src"')
        whole = (ROOT / "host" / "files" / "journald-paas.conf").read_text()
        self.at("systemd/journald.conf", "[Journal]\n#SystemMaxUse=\n#MaxRetentionSec=\n")
        self.assertIn("journald.conf.d/paas.conf", self.runs(lines))
        self.assertEqual(self.at("systemd/journald.conf.d/paas.conf"), whole)
        self.assertEqual((self.runs(lines), self.asked().count("systemctl restart systemd-journald")), ("", 1))
        self.at("systemd/journald.conf", "[Journal]\nSystemMaxUse=20G\n MaxRetentionSec = 1year\n")
        self.at("systemd/journald.conf.d/10-owner.conf", "[Journal]\nRateLimitBurst=5\n")
        self.runs(lines)
        self.assertEqual(self.at("systemd/journald.conf.d/paas.conf"), re.sub(r"^(SystemMaxUse|MaxRetentionSec|RateLimitBurst)=.*\n", "", whole, flags=re.M))
        self.assertEqual(self.asked().count("systemctl restart systemd-journald"), 2)


class Beside(unittest.TestCase):
    """The containers and volumes of the owner's own: out of sight with the platform's settings (R14-314)."""
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        self.home = self.d / "docker"

    def container(self, name, running=False, again=None, below="", text=None):
        c = self.home / below / "containers" / f"{name}{'0' * 30}"
        c.mkdir(parents=True)
        (c / "config.v2.json").write_text(text if text is not None else json.dumps({"Name": f"/{name}", "State": {"Running": running}}))
        (c / "hostconfig.json").write_text(json.dumps({"RestartPolicy": {"Name": again} if again is not None else None}))

    def says(self, **own):
        return dockerconf.beside(OURS, json.dumps({"data-root": str(self.home), **own}))

    def test_nothing_there(self):
        self.assertEqual(self.says(), (True, ""))
        self.home.mkdir()
        (self.home / "volumes").mkdir()
        (self.home / "volumes" / "metadata.db").touch()
        self.assertEqual(self.says(), (True, ""))

    def test_what_is_in_use_is_in_the_way(self):
        self.container("one", running=True)
        may, said = self.says()
        self.assertFalse(may)
        self.assertIn("on this server: the container one. With", said)
        self.assertIn('docs/install.md, "A server that has Docker already"', said)
        for n in ("two", "three", "four", "five", "six"):
            self.container(n, again="always")
        (self.home / "volumes" / "shop" / "_data").mkdir(parents=True)
        self.assertIn("the containers five, four, one, six and 2 more and the volume shop. ", self.says()[1])

    def test_a_volume_alone_is_data(self):
        (self.home / "volumes" / "shop" / "_data").mkdir(parents=True)
        self.assertEqual((self.says()[0], "of your own on this server: the volume shop. " in self.says()[1]), (False, True))

    def test_one_that_has_ended_is_said_and_no_more(self):
        for again in ("no", "", None):
            self.container(f"hello{again}", again=again)
        may, said = self.says()
        self.assertTrue(may)
        self.assertEqual(said, "the containers hello, helloNone, hellono, which ended, will be out of sight (docker rm, where it is not needed)")

    def test_one_that_cannot_be_read_counts_as_in_use(self):
        for i, text in enumerate(("{", "[]", '{"Name": "/x"}', '{"Name": "/x", "State": null}')):
            self.container(f"{'abcd'[i]}bcdefabcdef", text=text)
        self.assertIn("the containers abcdefabcdef, bbcdefabcdef, cbcdefabcdef, dbcdefabcdef. ", self.says()[1])

    def test_with_user_ids_of_its_own_already_everything_stays(self):
        self.container("shop", running=True, below="100000.100000")
        self.container("not-here", running=True, below="x.y")
        may, said = self.says(**{"userns-remap": "default"})
        self.assertTrue(may)
        self.assertEqual(said, "Docker is started again with the platform's settings: the container shop may publish ports on 127.0.0.1 only from then on")
        self.assertEqual(dockerconf.beside(OURS, json.dumps({**json.loads(OURS), "data-root": str(self.home)})), (True, ""))       # an installation's

    def test_as_the_scripts_ask(self):
        ours, own = ROOT / "host" / "files" / "docker-daemon.json", self.d / "daemon.json"
        self.container("shop", running=True)

        def ask():
            return subprocess.run([sys.executable, "-I", str(ROOT / "pctl" / "dockerconf.py"), "beside", str(ours), str(own)], capture_output=True, text=True)
        own.write_text(json.dumps({"data-root": str(self.home)}))
        self.assertEqual((ask().returncode, "the container shop" in ask().stdout, ask().stderr), (1, True, ""))
        own.write_text(OURS)
        self.assertEqual((ask().returncode, ask().stdout), (0, ""))


class Sources(unittest.TestCase):
    def test_both_ways_to_write_them(self):
        with tempfile.TemporaryDirectory() as t:
            etc = Path(t)
            (etc / "sources.list.d").mkdir()

            def named(text, name="x.list", uri=REPO, suite="noble"):
                f = etc / ("sources.list" if name == "sources.list" else f"sources.list.d/{name}")
                f.write_text(text)
                out = dockerconf.sources(etc, uri, suite)
                f.unlink()
                return [Path(x).name for x in out]
            two = MINE.replace("Suites: noble", "Suites: jammy\n noble")
            yes = ((OLD, "x.list"), (OLD, "sources.list"), (f"deb {REPO}/ noble stable", "x.list"), (f"  deb  [ arch=amd64 ]  {REPO}   noble  stable", "x.list"),
                   (MINE, "x.sources"), (f"# one\n\nTypes: deb-src\nURIs: {REPO}\nSuites: noble\n\n# two\n{MINE}", "x.sources"), (two, "x.sources"),
                   ("Enabled: yes\n" + MINE, "x.sources"), (MINE.replace("URIs", "uris").replace("Types: deb", "Types: deb deb-src"), "x.sources"))
            for text, name in yes:
                with self.subTest(text, name=name):
                    self.assertEqual(named(text, name), [name])
            for text, name in ((OLD.replace("noble", "jammy"), "x.list"), ("#" + OLD, "x.list"), (OLD.replace("deb ", "deb-src ", 1), "x.list"), (OLD, "x.list.save"),
                               (OLD, "x.sources"), (MINE, "x.list"), ("Enabled: no\n" + MINE, "x.sources"), ("Enabled: No\n" + MINE, "x.sources"),
                               (MINE.replace("Suites: noble", "Suites: jammy"), "x.sources"), ("#" + MINE.replace("\n", "\n#"), "x.sources")):
                with self.subTest(text, name=name):
                    self.assertEqual(named(text, name), [])
            self.assertEqual(dockerconf.sources(etc / "nothing", REPO, "noble"), [])
            (etc / "sources.list.d" / "b.sources").write_text(MINE)
            (etc / "sources.list.d" / "a.list").write_text(OLD)
            r = subprocess.run([sys.executable, "-I", str(ROOT / "pctl" / "dockerconf.py"), "sources", str(etc), REPO, "noble"], capture_output=True, text=True)
            self.assertEqual((r.returncode, [Path(x).name for x in r.stdout.splitlines()]), (0, ["a.list", "b.sources"]))


if __name__ == "__main__":
    unittest.main()
