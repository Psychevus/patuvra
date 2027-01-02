"""host/uninstall.sh: removes the platform, and only the platform (docs/install.md, "Remove").

- `--purge-data` deletes every directory the platform keeps (R10-1, docs/threat-model.md Review #10). Up to 0.22.0 it
  deleted /var/lib/paas and /etc/paas but not the root-only directories beside them: the copies of /etc/paas that
  upgrades keep (keys and secrets included), the state repository, the network-change records, the build worker's tree
  and the intake's. Every /var/lib/paas-* and /run/paas-* path the code uses must match a path the purge removes.
- Somebody else's containers, networks and volumes stay, and with them Docker (up to 0.25 every Compose project of the
  host was taken down, and `--purge-data` deleted /var/lib/docker without a question).
- Nothing of the platform is left that starts by itself or gives rights (up to 0.25: sockets, a path unit, sudo rules).

The script runs against a directory in place of / (PAAS_UNINSTALL_ROOT), with stubs for docker, systemctl, ufw and
apt-get. The real run is a step of poc/install-test.sh."""
import fcntl
import fnmatch
import json
import os
import pty
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "host" / "uninstall.sh"

DOCKER = r'''#!/usr/bin/env python3
"""docker, as far as the uninstaller asks: its objects are in $STUB/docker.json"""
import json, os, re, sys
f = os.path.join(os.environ["STUB"], "docker.json")
d = json.load(open(f))
a = sys.argv[1:]
with open(os.path.join(os.environ["STUB"], "calls"), "a") as log:
    log.write("docker " + " ".join(x for x in a if "{{" not in x) + "\n")
if d.get("down"):
    sys.exit("Cannot connect to the Docker daemon")
def show(fmt, o):
    labels = o.get("labels") or {}
    fmt = re.sub(r'\{\{\.Label "([^"]+)"\}\}', lambda m: labels.get(m.group(1), ""), fmt)
    print(fmt.replace("{{.ID}}", o.get("id", "")).replace("{{.Names}}", o["name"]).replace("{{.Name}}", o["name"])
          .replace("{{.Repository}}", o["name"]))
fmt = next((a[i + 1] for i, x in enumerate(a) if x in ("--format", "-f") and i + 1 < len(a)), "")
def drop(kind, names):
    rc = 0
    for n in names:
        o = next((x for x in d[kind] if n in (x["name"], x.get("id"))), None)
        if o is None or o.get("stuck") or (kind != "containers" and any(o["name"] in c.get("uses", []) for c in d["containers"])):
            print(f"Error: {n} is in use", file=sys.stderr); rc = 1
        else:
            d[kind].remove(o)
    json.dump(d, open(f, "w")); sys.exit(rc)
if a[0] == "info": pass
elif a[0] == "ps" and "publish=5000" in a:
    for c in d["containers"]:
        if "registry" in c["name"]: print(c["id"])
elif a[0] == "ps":
    for c in d["containers"]: show(fmt, c)
elif a[0] == "inspect":
    for i in a[3:]:
        c = next(x for x in d["containers"] if x["id"] == i)
        print("\n".join(c.get("uses", [])) if "Mounts" in fmt else c["image"])
elif a[0] == "stop": pass
elif a[0] == "rm": drop("containers", [x for x in a[1:] if not x.startswith("-")])
elif a[1] == "ls":
    for o in d[{"volume": "volumes", "network": "networks", "image": "images"}[a[0]]]: show(fmt, o)
elif a[1] == "rm":
    drop({"volume": "volumes", "network": "networks", "image": "images"}[a[0]], [x for x in a[2:] if not x.startswith("-")])
else: sys.exit("docker stub: " + " ".join(a))
'''
SYSTEMCTL = r'''#!/usr/bin/env bash
echo "systemctl $*" >> "$STUB/calls"
if [[ $1 == list-unit-files ]]; then
  cd "$PAAS_UNINSTALL_ROOT/etc/systemd/system" || exit 0
  for u in ${!#}; do [[ ! -e $u ]] || echo "$u enabled enabled"; done
fi
case $1 in is-enabled|is-active) [[ -e $STUB/ingress ]] ;; esac
'''


def ours(name: str, image: str = "img-a", uses=(), project: str = "", **labels) -> dict:
    lab = {f"paas.{k}": v for k, v in labels.items()}
    if project:
        lab["com.docker.compose.project"] = project
    return {"id": f"id-{name}", "name": name, "image": image, "uses": list(uses), "labels": lab}


class Run(unittest.TestCase):
    """The script itself, on a host that also runs somebody else's stack."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root, self.stub = Path(t.name, "host"), Path(t.name, "stub")
        (self.stub / "bin").mkdir(parents=True)
        for name, text in (("docker", DOCKER), ("systemctl", SYSTEMCTL),
                           ("apt-get", '#!/bin/sh\necho "apt-get $*" >> "$STUB/calls"\n'),
                           ("dpkg-query", '#!/bin/sh\nfor p; do case $p in docker*|containerd*) echo "$p installed";; esac; done\n'),
                           ("ufw", '#!/bin/sh\necho "ufw $*" >> "$STUB/calls"\n'),
                           ("nft", '#!/bin/sh\necho "nft $*" >> "$STUB/calls"\n'),          # never this machine's: the script looks in the sbin directories too
                           ("ip", '#!/bin/sh\necho "ip $*" >> "$STUB/calls"\n[ ! -e "$STUB/no-bridge" ]\n'),
                           ("hostname", "#!/bin/sh\necho shop1\n"), ("apparmor_parser", "#!/bin/sh\n")):
            (self.stub / "bin" / name).write_text(text)
            (self.stub / "bin" / name).chmod(0o755)
        for unit in (ROOT / "host" / "systemd").glob("paas-*"):
            self.put(f"etc/systemd/system/{unit.name}")
        for f in ("etc/systemd/system/nextcloud.service", "etc/systemd/system/paas-ingress.service.d/console.conf",
                  "etc/systemd/system/docker.service.d/paas-secrets.conf", "etc/systemd/system/docker.service.d/paas-disk.conf",
                  "etc/systemd/system/containerd.service.d/paas-disk.conf", "etc/sudoers.d/patuvra", "etc/sudoers.d/people",
                  "etc/needrestart/conf.d/paas.conf", "etc/tmpfiles.d/paas-edge.conf", "etc/docker/daemon.json", "usr/local/sbin/pctl", "usr/local/bin/restic",
                  "usr/local/lib/patuvra/pctl.py", "usr/local/lib/paas/caddy", "usr/local/share/patuvra/console/app.js", "etc/paas/keys/host.agekey",
                  "var/lib/paas/active.json", "var/lib/paas-upgrades/a.etc-paas.tgz", "var/lib/docker/volumes/x",
                  "run/paas/secrets/shop", "var/log/paas-edge/access.log", "var/lib/other/data"):
            self.put(f)
        self.world = {
            "containers": [
                ours("shop-production-web-1", uses=["paas.shop.production.data"], project="shop-production-1", managed="true",
                     app="shop"),
                ours("paas-edge-caddy-1", project="paas-edge", platform="true"),
                ours("paas-svc-main", uses=["paas-svc-main"], platform="true", **{"service-name": "main"}),
                ours("patuvra-registry", uses=["patuvra-registry"], platform="true"),
                {"id": "id-erp", "name": "customer-erp-db-1", "image": "img-x", "uses": ["erp_db"],
                 "labels": {"com.docker.compose.project": "customer-erp"}},
                {"id": "id-alone", "name": "alone", "image": "img-y", "uses": [], "labels": {}}],
            "volumes": [ours("paas.shop.production.data", app="shop"), ours("paas-svc-main", platform="true"),
                        ours("paas-svc-old", platform="true"), {"name": "patuvra-registry"},
                        {"name": "erp_db", "labels": {"com.docker.compose.project": "customer-erp"}}, {"name": "f00d"}],
            "networks": [ours("paas-edge-net", platform="true"), ours("paas-shop-production", app="shop"),
                         {"name": "shop-production-1_default", "labels": {"com.docker.compose.project": "shop-production-1"}},
                         {"name": "customer-erp_default", "labels": {"com.docker.compose.project": "customer-erp"}},
                         {"name": "bridge"}],
            "images": [{"id": "img-a", "name": "127.0.0.1:5000/shop"}, {"id": "img-old", "name": "127.0.0.1:5000/shop"},
                       {"id": "img-x", "name": "postgres"}]}

    def put(self, path: str) -> None:
        f = self.root / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("x")

    def alone(self) -> None:
        """Only the platform uses this Docker."""
        self.world["containers"] = [c for c in self.world["containers"] if any(k.startswith("paas.") for k in c["labels"])]
        self.world["volumes"] = [v for v in self.world["volumes"] if v["name"].startswith(("paas", "patuvra"))]

    def script(self, *args: str, stdin=subprocess.DEVNULL, expect: int | None = 0) -> str:
        (self.stub / "docker.json").write_text(json.dumps(self.world))
        env = {"PATH": f"{self.stub / 'bin'}:/usr/bin:/bin", "STUB": str(self.stub), "PAAS_UNINSTALL_ROOT": str(self.root)}
        r = subprocess.run(["bash", str(SCRIPT), *args], env=env, stdin=stdin, capture_output=True, text=True, timeout=60)
        self.out = r.stdout + r.stderr
        self.after = json.loads((self.stub / "docker.json").read_text())
        if expect is not None:
            self.assertEqual(r.returncode, expect, self.out)
        return self.out

    def typed(self, text: str, *args: str, expect: int = 0) -> str:
        """The script on a terminal, with TEXT typed at its question."""
        host, term = pty.openpty()
        try:
            os.write(host, text.encode() + b"\n")
            return self.script(*args, stdin=term, expect=expect)
        finally:
            os.close(host)
            os.close(term)

    def names(self, kind: str) -> list[str]:
        return [o["name"] for o in self.after[kind]]

    def calls(self) -> str:
        f = self.stub / "calls"
        return f.read_text() if f.exists() else ""

    def left(self, path: str) -> bool:
        return (self.root / path).exists()

    def untouched(self) -> None:
        self.assertEqual(self.after, self.world)
        self.assertTrue(self.left("usr/local/sbin/pctl") and self.left("etc/systemd/system/paas-boot.service"))
        self.assertNotRegex(self.calls(), r"systemctl (stop|disable)|docker (stop|rm)|apt-get")

    # -- somebody else's

    def test_another_stack_on_this_host_keeps_running(self):
        out = self.script("--yes")
        self.assertEqual(self.names("containers"), ["customer-erp-db-1", "alone"])
        self.assertEqual(self.names("networks"), ["customer-erp_default", "bridge"])
        self.assertEqual(self.names("volumes"), [v["name"] for v in self.world["volumes"]])          # all data, theirs and ours
        self.assertNotIn("compose", self.calls())
        self.assertNotRegex(self.calls(), r"docker (stop|rm) .*(erp|alone)")
        self.assertIn("customer-erp-db-1 (project customer-erp)", out)                               # and it is said
        self.assertTrue(self.left("etc/systemd/system/nextcloud.service") and self.left("etc/sudoers.d/people"))

    def test_the_apps_stop_before_the_databases_they_use(self):
        self.script("--yes")
        stops = [ln for ln in self.calls().splitlines() if ln.startswith("docker stop")]
        self.assertEqual(stops[0], "docker stop id-shop-production-web-1")
        self.assertIn("id-paas-svc-main", stops[1])

    # -- the platform's

    def test_a_drill_a_rehearsal_and_a_helper_that_still_run_go_too(self):
        self.world["containers"] += [ours("paas-drill-main-1", drill="true"), ours("paas-rehearse-shop-1", rehearsal="shop"), ours("quirky_bell", step="true")]
        self.script("--yes")
        self.assertEqual(self.names("containers"), ["customer-erp-db-1", "alone"])

    def test_nothing_that_starts_by_itself_or_gives_rights_is_left(self):
        self.script("--yes")
        self.assertEqual([p.name for p in (self.root / "etc/systemd/system").glob("paas-*")], [])
        for f in ("etc/sudoers.d/patuvra", "etc/tmpfiles.d/paas-edge.conf", "usr/local/sbin/pctl", "usr/local/lib/patuvra",
                  "usr/local/share/patuvra", "etc/systemd/system/docker.service.d/paas-secrets.conf", "run/paas",
                  "etc/systemd/system/docker.service.d/paas-disk.conf", "etc/systemd/system/containerd.service.d/paas-disk.conf",
                  "etc/needrestart"):                                           # made for our file where needrestart is not installed
            self.assertFalse(self.left(f), f)
        disabled = [ln for ln in self.calls().splitlines() if ln.startswith("systemctl disable --now")]
        for unit in ("paas-watchdog.timer", "paas-autodeploy.path", "paas-edge.socket", "paas-console.socket", "paas-boot.service"):
            self.assertTrue(any(f" {unit}" in ln for ln in disabled), unit)
        self.assertIn(".timer", disabled[0])                                # what starts the others first
        self.assertIn(".service", disabled[-1])

    def test_the_keys_of_other_servers_go_and_the_owners_stay(self):
        self.put("root/.ssh/authorized_keys")
        f = self.root / "root/.ssh/authorized_keys"
        own = "ssh-ed25519 AAAA me@laptop\nssh-ed25519 BBBB paas-standby notes of mine\n"
        f.write_text(own + "restrict,from=\"10.0.0.5\",command=\"rrsync -wo /x\" ssh-ed25519 CCCC paas-standby\n"
                     "restrict,from=\"10.0.0.5\",command=\"/usr/local/sbin/pctl build serve abc\" ssh-ed25519 DDDD paas-build-for\n")
        f.chmod(0o600)
        self.script("--yes", "--dry-run")
        self.assertIn("paas-build-for", f.read_text())
        self.script("--yes")
        self.assertEqual((f.read_text(), f.stat().st_mode & 0o777), (own, 0o600))

    def test_what_the_installer_writes_is_what_the_uninstaller_removes(self):
        """The sudo rules' file, the tmpfiles entries, what systemd and needrestart are told and every command, by the names host/bootstrap.sh and
        host/releases.sh give them: laid down in the stand-in for the server, and gone when the script has run."""
        boot = (ROOT / "host" / "bootstrap.sh").read_text()
        written = set(re.findall(r"/etc/(?:sudoers\.d/patuvra|(?:tmpfiles\.d|needrestart/conf\.d|systemd/[a-z.]+\.d|systemd/system/[a-z]+\.service\.d)/paas[a-z.-]*)", boot))
        self.assertLessEqual({"/etc/sudoers.d/patuvra", "/etc/needrestart/conf.d/paas.conf"}, written)
        commands = re.search(r"^COMMANDS=\(([^)]+)\)", (ROOT / "host" / "releases.sh").read_text(), re.M)[1].split()
        self.assertIn("pctl", commands)
        written |= {f"/usr/local/sbin/{c}" for c in commands}
        for f in written:
            self.put(f[1:])
        self.put("etc/needrestart/needrestart.conf")                                # a server that has needrestart keeps it
        self.script("--yes")
        self.assertEqual([f for f in sorted(written) if self.left(f[1:])], [])
        self.assertTrue(self.left("etc/needrestart/needrestart.conf"))

    def test_the_data_stays_and_the_way_back_to_it_is_said(self):
        out = self.script("--yes")
        for f in ("etc/paas/keys/host.agekey", "var/lib/paas/active.json", "var/lib/paas-upgrades/a.etc-paas.tgz",
                  "var/lib/docker/volumes/x", "etc/docker/daemon.json"):
            self.assertTrue(self.left(f), f)
        self.assertIn("systemctl start paas-boot", out)

    def test_direct_https_is_closed_in_the_firewall(self):
        self.put("../stub/ingress")
        self.script("--yes")
        self.assertIn("ufw delete allow 443/tcp", self.calls())

    def test_the_registrys_port_is_anybodys_again_once_the_registry_is_gone(self):
        """R15-88: the fence stayed until the next boot, and whoever used port 5000 next on this server was refused; the name server's address stayed too."""
        self.script("--yes")
        self.assertIn("nft delete table inet paas_registry\n", self.calls())
        self.assertIn("ip address del 169.254.53.53/32 dev lo\n", self.calls())

    def test_a_registry_that_does_not_go_keeps_its_fence(self):
        self.world["containers"][3]["stuck"] = True
        self.script("--yes", expect=1)
        self.assertNotIn("paas_registry", self.calls())

    def test_a_container_that_does_not_go_is_named_and_the_exit_says_so(self):
        self.world["containers"][2]["stuck"] = True
        out = self.script("--yes", expect=1)
        self.assertIn("container paas-svc-main", out.split("not finished")[1])

    # -- asking

    def test_it_asks_first(self):
        self.typed("n", expect=2)
        self.untouched()
        self.typed("y")
        self.assertEqual(self.names("containers"), ["customer-erp-db-1", "alone"])

    def test_without_a_terminal_it_needs_yes(self):
        self.assertIn("add --yes", self.script(expect=2))
        self.untouched()

    def test_a_dry_run_and_an_unknown_option_change_nothing(self):
        out = self.script("--dry-run", "--purge-data")
        self.assertIn("shop-production-web-1", out)
        self.untouched()
        self.assertIn("--purge-everything", self.script("--purge-everything", "--yes", expect=2))
        self.untouched()

    def test_deleting_the_data_needs_the_hosts_name(self):
        for args in (["--purge-data"], ["--purge-data", "--yes"], ["--purge-data", "--confirm", "shop2"]):
            self.assertIn("--confirm shop1", self.script(*args, expect=2))
            self.untouched()
        self.typed("y", "--purge-data", expect=2)
        self.untouched()
        self.typed("shop1", "--purge-data")
        self.assertFalse(self.left("etc/paas"))

    def test_a_running_upgrade_is_not_cut_off(self):
        fd = os.open(self.root / "var/lib/paas-upgrades", os.O_RDONLY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        self.assertIn("an upgrade is running", self.script("--yes", expect=2))
        self.untouched()

    # -- deleting the data

    def test_purging_keeps_docker_while_somebody_else_uses_it(self):
        out = self.script("--purge-data", "--confirm", "shop1")
        self.assertTrue(self.left("var/lib/docker/volumes/x") and self.left("etc/docker/daemon.json"))
        self.assertNotIn("apt-get", self.calls())
        self.assertIn("kept Docker and /var/lib/docker", out)
        self.assertEqual(self.names("containers"), ["customer-erp-db-1", "alone"])
        self.assertEqual(self.names("volumes"), ["erp_db", "f00d"])          # the registry's, which has no label, went too
        self.assertEqual(self.names("images"), ["postgres"])
        for f in ("etc/paas", "var/lib/paas", "var/lib/paas-upgrades", "var/log/paas-edge"):
            self.assertFalse(self.left(f), f)
        self.assertTrue(self.left("var/lib/other/data"))

    def test_what_docker_held_before_the_platform_is_somebody_elses(self):
        """An installation up to 0.26 gave Docker another directory, so Docker says nothing of them (R14-314)."""
        self.alone()
        self.put("var/lib/docker/volumes/shop-files/_data/index.html")
        out = self.script("--purge-data", "--confirm", "shop1")
        self.assertTrue(self.left("var/lib/docker/volumes/shop-files/_data/index.html"))
        self.assertIn("shop-files", out)
        self.assertNotIn("apt-get", self.calls())
        self.assertEqual(self.names("volumes"), [])                          # the platform's own went

    def test_a_container_from_before_the_platform(self):
        self.alone()
        c = self.root / "var/lib/docker/containers/0a1b2c"
        c.mkdir(parents=True)
        (c / "config.v2.json").write_text('{"Name": "/old-shop", "State": {"Running": false}}')
        (c / "hostconfig.json").write_text('{"RestartPolicy": {"Name": "no"}}')
        self.assertIn("old-shop (from before the platform)", self.script("--purge-data", "--purge-docker", "--confirm", "shop1"))
        self.assertTrue(c.is_dir() and self.left("etc/docker/daemon.json"))

    def test_dockers_key_stays_while_another_entry_names_it(self):
        self.alone()
        for f in ("etc/apt/keyrings/docker.asc", "etc/apt/sources.list.d/docker.sources"):
            self.put(f)
        own = self.root / "etc/apt/sources.list.d/own.list"
        own.write_text("deb [signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu noble stable\n")
        self.script("--purge-docker", "--yes")
        self.assertEqual([self.left(f"etc/apt/{f}") for f in ("keyrings/docker.asc", "sources.list.d/docker.sources", "sources.list.d/own.list")], [True, False, True])
        own.unlink()
        self.script("--purge-docker", "--yes")
        self.assertFalse(self.left("etc/apt/keyrings/docker.asc"))

    def test_a_volume_nobody_mounts_is_somebody_elses_data_too(self):
        self.world["containers"] = self.world["containers"][:4]              # their stack is down; its volumes are not
        self.script("--purge-data", "--confirm", "shop1")
        self.assertTrue(self.left("var/lib/docker/volumes/x"))
        self.assertEqual(self.names("volumes"), ["erp_db", "f00d"])

    def test_purging_a_host_of_its_own_removes_docker_with_its_data(self):
        self.alone()
        self.script("--purge-data", "--confirm", "shop1")
        self.assertRegex(self.calls(), r"systemctl stop docker\.socket docker\.service containerd\.service\n(.*\n)*apt-get -o DPkg::Lock::Timeout=300 purge -y docker-ce")
        self.assertIn("ip link delete docker0", self.calls())        # or the next installation finds its addresses taken (R14-65)
        for f in ("var/lib/docker", "etc/docker/daemon.json", "etc/paas", "var/lib/paas"):
            self.assertFalse(self.left(f), f)

    def test_a_directory_that_is_a_disk_of_its_own_is_emptied(self):
        """/var/lib/docker often is one: rm said that it is busy, and the script ended there without a word (R14-144)."""
        self.alone()
        self.put("var/lib/docker/lost+found/x")
        (self.stub / "bin" / "mountpoint").write_text('#!/bin/sh\ncase $2 in */var/lib/docker) exit 0;; esac\nexit 1\n')
        (self.stub / "bin" / "mountpoint").chmod(0o755)
        self.script("--purge-data", "--confirm", "shop1")
        self.assertEqual([f.name for f in (self.root / "var/lib/docker").iterdir()], ["lost+found"])
        self.assertFalse(self.left("var/lib/paas"))

    def test_what_cannot_be_deleted_is_named_and_the_rest_goes_all_the_same(self):
        self.alone()
        real = "/bin/rm" if os.path.exists("/bin/rm") else "/usr/bin/rm"
        (self.stub / "bin" / "rm").write_text(f'#!/bin/sh\ncase "$*" in *"/var/lib/paas") exit 1;; esac\nexec {real} "$@"\n')
        (self.stub / "bin" / "rm").chmod(0o755)
        out = self.script("--purge-data", "--confirm", "shop1", expect=1)
        self.assertRegex(out, r"not finished\. Still here:\n\[uninstall\]   - \S*/var/lib/paas: \S+, a disk is mounted in it")
        self.assertFalse(self.left("etc/paas") or self.left("var/lib/docker"))

    def test_dockers_bridge_goes_only_with_docker(self):
        self.script("--yes")
        self.assertNotIn("docker0", self.calls())
        self.script("--purge-docker", "--yes")                               # somebody else uses this Docker
        self.assertNotIn("link delete", self.calls())

    def test_a_host_without_the_bridge_is_done_all_the_same(self):
        self.alone()
        (self.stub / "no-bridge").touch()
        self.script("--purge-docker", "--yes")
        self.assertNotIn("link delete", self.calls())

    def test_packages_that_stay_are_said_and_keep_their_bridge(self):
        self.alone()
        (self.stub / "bin" / "apt-get").write_text("#!/bin/sh\nexit 100\n")
        self.assertIn("the Docker packages", self.script("--purge-docker", "--yes", expect=1))
        self.assertNotIn("link delete", self.calls())

    def test_packages_that_are_gone_already_are_no_failure(self):
        """The second run after one that was cut off: apt does not know the names any more (R14-144)."""
        self.alone()
        (self.stub / "bin" / "apt-get").write_text("#!/bin/sh\nexit 100\n")
        (self.stub / "bin" / "dpkg-query").write_text("#!/bin/sh\necho docker-ce not-installed\nexit 1\n")
        self.assertNotIn("Still here", self.script("--purge-data", "--confirm", "shop1"))

    def test_a_purge_names_what_it_leaves_outside_its_own_directories(self):
        """The state repository and a local backup repository are where the owner put them: named, never deleted."""
        self.assertNotIn("delete it by hand", self.script("--purge-data", "--dry-run"))
        self.put("srv/git/state.git/HEAD")
        self.put("var/backups/paas/repo/config")
        self.put("srv/backups/repo/config")
        (self.root / "etc/paas/backup.env").write_text("# where\nexport RESTIC_REPOSITORY='/srv/backups/repo'\nRESTIC_PASSWORD_FILE=/root/p\n")
        out = self.script("--purge-data", "--confirm", "shop1")
        for d in ("/srv/git/state.git", "/var/backups/paas", "/srv/backups/repo"):
            self.assertEqual(out.count(f"- {d}: delete it by hand"), 1, d)
        self.assertTrue((self.root / "srv/git/state.git/HEAD").exists() and (self.root / "var/backups/paas/repo/config").exists())

    def test_docker_kept_its_data_on_another_disk(self):
        """`data-root`: the settings go with Docker, and nothing else says where the rest of it lies (R14-309)."""
        (self.root / "etc/docker/daemon.json").write_text('{"data-root": "/mnt/big"}')
        self.alone()
        self.assertIn("- /mnt/big, where this server's owner put Docker's data", self.script("--purge-data", "--dry-run"))
        self.assertNotIn("/mnt/big", self.script("--purge-docker", "--dry-run"))

    def test_a_docker_that_does_not_answer_is_not_an_empty_one(self):
        self.world["down"] = True
        for args in (["--purge-data", "--confirm", "shop1"], ["--purge-docker", "--yes"]):
            self.assertIn("does not answer", self.script(*args, expect=2))
            self.untouched()
        out = self.script("--yes", expect=1)                                 # the rest goes; the containers are said to be left
        self.assertFalse(self.left("usr/local/sbin/pctl"))
        self.assertIn("run host/uninstall.sh again", out)


def purged() -> list[str]:
    text = SCRIPT.read_text()
    block = text[text.index("if ((PURGE_DATA)); then\n  say \"deleting"):]
    block = block[:block.index("\nfi")]
    out = []
    for line in block.splitlines():
        line = line.split("#", 1)[0].strip()
        if "wipe " in line:
            out += [p.replace('"$R"', "") for p in line.split("wipe ", 1)[1].split()]
    return out


def used() -> set[str]:
    r = subprocess.run(["git", "-C", str(ROOT), "grep", "-ohE", r"/(var/lib|run)/paas-[a-z-]+", "--", "pctl", "host",
                        "install.sh"], capture_output=True, text=True)
    found = set(r.stdout.split())
    if not found:                       # not a git checkout (a release tarball): read the files instead
        for f in [*(ROOT / "pctl").glob("*.py"), *(ROOT / "host").rglob("*"), ROOT / "install.sh"]:
            if f.is_file():
                found |= set(re.findall(r"/(?:var/lib|run)/paas-[a-z-]+", f.read_text(errors="replace")))
    return {p.rstrip("-") for p in found}


class Purge(unittest.TestCase):
    def test_every_platform_directory_is_purged(self):
        pats = [*purged(), "/run/paas", "/run/paas-*"]                       # /run goes with or without --purge-data
        self.assertIn('rm -rf "$R"/run/paas "$R"/run/paas-*', SCRIPT.read_text())
        self.assertIn("/var/lib/paas", pats)
        self.assertIn("/etc/paas", pats)
        missing = sorted(d for d in used() if not any(fnmatch.fnmatchcase(d, p) for p in pats))
        self.assertEqual(missing, [], f"--purge-data leaves {missing}")

    def test_the_known_root_only_directories_are_among_them(self):
        pats = purged()
        for d in ("/var/lib/paas-git", "/var/lib/paas-upgrades", "/var/lib/paas-net-changes", "/var/lib/paas-ledger",
                  "/var/lib/paas-build", "/var/lib/paas-ingress", "/var/log/paas-edge"):
            self.assertTrue(any(fnmatch.fnmatchcase(d, p) for p in pats), d)

    def test_patterns_stay_inside_the_platforms_names(self):
        for p in purged():
            self.assertRegex(p, r"^/(var/lib|var/log|etc|run)/(docker|containerd|paas|paas-\*|private/paas-\*)$")

    def test_script_parses(self):
        self.assertEqual(subprocess.run(["bash", "-n", str(SCRIPT)]).returncode, 0)


if __name__ == "__main__":
    unittest.main()
