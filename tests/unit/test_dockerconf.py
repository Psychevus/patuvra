"""/etc/docker/daemon.json keeps what this server's owner has in it (pctl/dockerconf.py), and Docker is started again only for a change.

Seen on a lab server whose owner had moved Docker's data to a larger disk (R14-309): the upgrade wrote its own file over it, Docker began
with an empty directory, five apps and two databases were away, and the way back to the release before left them away."""
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import dockerconf  # noqa: E402
import dockerdown  # noqa: E402

FILE = ROOT / "host" / "files" / "docker-daemon.json"
OURS = FILE.read_text()
MINE = json.loads(OURS)
POOL = {"base": "172.30.0.0/16", "size": 24}


class Settings(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        (self.t / "subuid").write_text("dockremap:100000:65536\nworkers:700000:65536\n")
        m = mock.patch.object(dockerconf, "SUBUID", self.t / "subuid")
        m.start()
        self.addCleanup(m.stop)

    def made(self, theirs) -> tuple[dict, dict]:
        out, lost = dockerconf.text(OURS, theirs if isinstance(theirs, str) or theirs is None else json.dumps(theirs))
        return json.loads(out), lost

    def test_what_is_the_owners_stays(self):
        own = {"data-root": "/mnt/big", "registry-mirrors": ["https://mirror.example.org"], "mtu": 1450, "dns": ["10.0.0.2"],
               "proxies": {"https-proxy": "http://proxy.example.org:3128"}}
        self.assertEqual(self.made(own), ({**own, **MINE}, {}))

    def test_a_file_that_says_all_of_it_is_not_written_again(self):
        """Every change of it starts Docker again: not at each upgrade."""
        for theirs in (OURS, OURS.replace("{\n", '{ "data-root": "/mnt/big",\n', 1), json.dumps(MINE), json.dumps({"mtu": 1450, **MINE}, indent=7)):
            with self.subTest(theirs[:40]):
                self.assertEqual(dockerconf.text(OURS, theirs), (theirs, {}))
        first, _ = dockerconf.text(OURS, '{"mtu": 1450}')
        self.assertEqual(dockerconf.text(OURS, first), (first, {}))

    def test_a_server_without_the_file_gets_the_platforms_to_the_byte(self):
        for theirs in (None, "", " \n", "\ufeff", "{}"):
            self.assertEqual(dockerconf.text(OURS, theirs), (OURS, {}), repr(theirs))

    def test_what_cannot_stay_is_named(self):
        """Each of these keeps the platform, or Docker itself, from working."""
        for theirs, lost in (({"log-driver": "json-file", "log-opts": {"max-size": "10m"}}, {"log-driver", "log-opts"}),
                             ({"log-opts": {"max-size": "10m"}}, {"log-opts"}),
                             ({"icc": True, "live-restore": False}, {"icc", "live-restore"}),
                             ({"iptables": False, "ip-forward": False, "ip-masq": False}, {"iptables", "ip-forward", "ip-masq"}),
                             ({"bridge": "none"}, {"bridge"})):
            with self.subTest(theirs):
                out, said = self.made(theirs)
                self.assertEqual((out, set(said)), (MINE, lost))
        self.assertEqual(self.made({"log-driver": "journald", "log-opts": {"env": "A"}, "iptables": True, "bridge": "br0"}),
                         ({**MINE, "log-opts": {"env": "A"}, "iptables": True, "bridge": "br0"}, {}))

    def test_the_users_whose_ids_the_containers_have(self):
        """Another one is another directory of Docker's: nothing is there any more. One without a range of ids does not let it start."""
        for user, stays in (("workers", True), ("workers:workers", True), ("dockremap", True), ("default", True), ("nobody", False),
                            ("1000:1000", False), ("", False), (None, False), ("work", False)):
            with self.subTest(user):
                out, lost = self.made({"userns-remap": user})
                self.assertEqual(out["userns-remap"], user if stays else "default")
                self.assertEqual(set(lost), set() if stays else {"userns-remap"})
        (self.t / "subuid").unlink()
        self.assertEqual(self.made({"userns-remap": "workers"})[0]["userns-remap"], "default")

    def test_a_pool_for_more_networks_stays_beside_the_platforms_own(self):
        more, wide = {"base": "10.9.0.0/16", "size": 24}, {"base": "172.16.0.0/12", "size": 24}
        for theirs, then in (([POOL, more], [POOL, more]), ([more, POOL], [more, POOL]), ([more], [POOL, more]), ([wide], [POOL]), ([], [POOL]),
                             ([{"size": 24}, "x", {"base": "no", "size": 1}, more], [POOL, more]), ("x", [POOL]),
                             ([{"base": "fd00:9::/48", "size": 64}], [POOL, {"base": "fd00:9::/48", "size": 64}])):
            with self.subTest(theirs):
                self.assertEqual(self.made({"default-address-pools": theirs})[0]["default-address-pools"], then)

    def test_a_file_docker_could_not_read_either(self):
        for theirs in ("{", "[]", '"x"', "\0"):
            out, lost = self.made(theirs)
            self.assertEqual((out, list(lost)), (MINE, [""]), theirs)

    def test_as_the_installer_asks_it(self):
        def ask(*a):
            return subprocess.run([sys.executable, "-I", str(ROOT / "pctl" / "dockerconf.py"), *map(str, a)], capture_output=True, text=True)
        f = self.t / "daemon.json"
        r = ask("merge", FILE, f)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, OURS, ""))
        self.assertEqual((ask("same", FILE, f).returncode, ask("home", f).stdout), (1, "/var/lib/docker\n"))
        f.write_text('{"data-root": "/mnt/big", "icc": true}')
        r = ask("merge", FILE, f)
        self.assertEqual((json.loads(r.stdout), r.stderr), ({"data-root": "/mnt/big", **MINE}, "icc: true\n"))
        self.assertEqual((ask("same", FILE, f).returncode, ask("home", f).stdout), (1, "/mnt/big\n"))
        f.write_text(r.stdout)
        self.assertEqual(ask("same", FILE, f).returncode, 0)
        f.write_bytes(b"\xff\xfe{")
        r = ask("merge", FILE, f)
        self.assertEqual((r.stdout, r.returncode, len(r.stderr.splitlines())), (OURS, 0, 1))
        self.assertEqual((ask("home", f).stdout, ask("else").returncode), ("/var/lib/docker\n", 2))

    def test_the_installer_and_the_check_before_it_ask(self):
        """The bootstrap wrote the platform's file as it is over the owner's (R14-309), and the check took a server with one more setting for a stranger's."""
        boot, pre = (ROOT / "host" / "bootstrap.sh").read_text(), (ROOT / "host" / "preflight.sh").read_text()
        self.assertNotRegex(boot, r'install_file "\$REPO_DIR/host/files/docker-daemon\.json"')
        self.assertRegex(boot, r'dockerconf\.py" merge "\$REPO_DIR/host/files/docker-daemon\.json" /etc/docker/daemon\.json')
        self.assertLess(boot.index("dockerd --validate"), boot.index('install_file "$tmp" /etc/docker/daemon.json'))
        self.assertRegex(pre, r'CONF=.*pctl/dockerconf\.py OURS=.*files/docker-daemon\.json\nTHEIRS=.*/etc/docker/daemon\.json')
        self.assertIn('python3 -I "$CONF" same "$OURS" "$THEIRS"', pre)

    def test_a_unit_waits_for_the_disks_of_its_data(self):
        """A link is followed: systemd looks at the path as it is written. What a unit file would read as something else is left out."""
        (self.t / "big").mkdir()
        (self.t / "docker").symlink_to(self.t / "big")
        said = dockerconf.waits_for(str(self.t / "docker"), "/var/lib/containerd", "/a b", "/x%i", 'q"', "rel")
        self.assertEqual(said.splitlines()[1:], ["[Unit]", f"RequiresMountsFor={self.t}/docker {self.t}/big /var/lib/containerd"])
        r = subprocess.run([sys.executable, "-I", str(ROOT / "pctl" / "dockerconf.py"), "wait", "/mnt/big", "/mnt/big"], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout.splitlines()[-1]), (0, "RequiresMountsFor=/mnt/big"))
        boot = (ROOT / "host" / "bootstrap.sh").read_text()
        self.assertRegex(boot, r'dockerconf\.py" wait "\$docker_home" /var/lib/containerd >"\$tmp"\ninstall_file "\$tmp" /etc/systemd/system/docker\.service\.d/paas-disk\.conf')
        self.assertRegex(boot, r'dockerconf\.py" wait /var/lib/containerd >"\$tmp"\ninstall_file "\$tmp" /etc/systemd/system/containerd\.service\.d/paas-disk\.conf')

    def test_dockers_directory(self):
        with mock.patch.object(dockerdown, "DAEMON", self.t / "daemon.json"):
            self.assertEqual(dockerdown.home(), "/var/lib/docker")
            for root, at in (("/mnt/big", "/mnt/big"), ("mnt", "/var/lib/docker"), (7, "/var/lib/docker")):
                (self.t / "daemon.json").write_text(json.dumps({"data-root": root}))
                self.assertEqual(dockerdown.home(), at)


if __name__ == "__main__":
    unittest.main()
