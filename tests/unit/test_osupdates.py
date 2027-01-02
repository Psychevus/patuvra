"""The system's own security updates: switched off, refused by apt, not looked up, not installed (pctl/osupdates.py, R14-313).

What apt, systemd and the archives' lists say was copied from an Ubuntu 24.04 and a Debian 12."""
import fcntl
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import osupdates as ou  # noqa: E402

ON = "on='1'\nlists='1'\ninstall='1'\n"
RUNS = "Id=apt-daily.timer\nActiveState=active\nUnitFileState=enabled\n\nId=apt-daily-upgrade.timer\nActiveState=active\nUnitFileState=enabled\n"
TWO_KEYS = ("E: Conflicting values set for option Signed-By regarding source https://download.docker.com/linux/ubuntu/ noble: "
            "/etc/apt/keyrings/docker.gpg != /etc/apt/keyrings/docker.asc\nE: The list of sources could not be read.\n")
INST = ("Inst libc6 [2.39-0ubuntu8.4] (2.39-0ubuntu8.6 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n"
        "Inst tzdata [2025a-0] (2025b-0 Ubuntu:24.04/noble-updates [all])\n"
        "Inst libssl3 [3.0.15-1] (3.0.17-1 Debian-Security:12/stable-security [amd64])\nConf libc6 (2.39-0ubuntu8.6 Ubuntu:24.04/noble-security [amd64])\n")
DAY = 86400
NOW = time.time()


class Facts(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        d = self.d = Path(t.name)
        for x in ("lists", "stamps", "dpkg"):
            (d / x).mkdir()
        (d / "tool").touch()
        (d / "dpkg" / "lock").touch()
        for name, value in (("TOOL", d / "tool"), ("LISTS", d / "lists"), ("STAMPS", d / "stamps"), ("LOCKS", (d / "dpkg" / "none", d / "dpkg" / "lock")),
                            ("MACHINE", d / "machine-id")):
            p = mock.patch.object(ou, name, value)
            p.start()
            self.addCleanup(p.stop)
        (d / "etc" / "sources.list.d").mkdir(parents=True)
        (d / "etc" / "sources.list.d" / "docker.sources").write_text("Types: deb\n")
        (d / "status").touch()
        reads = mock.patch.object(ou, "READS", (d / "etc", d / "lists", d / "status"))
        reads.start()
        self.addCleanup(reads.stop)
        self.says = {"apt-config": (0, ON), "systemctl": (0, RUNS), "check": (0, ""), "upgrade": (0, INST)}
        self.asked = []

    def run_(self, cmd):
        self.asked.append(" ".join(cmd))
        return self.says["check" if "check" in cmd else "upgrade" if "upgrade" in cmd else cmd[0]]

    def facts(self, was=None):
        with mock.patch.object(ou, "_run", self.run_), mock.patch.object(Path, "exists", lambda p, e=Path.exists: True if str(p) == "/usr/bin/apt-get" else e(p)):
            return ou.facts(was)

    def apt(self, was) -> tuple[dict, list[str]]:
        """The next hour's facts, and what apt was asked for them."""
        self.asked.clear()
        f = self.facts(json.loads(json.dumps(was)))
        return f, [w for q in self.asked for w in ("check", "upgrade") if q.startswith("apt-get ") and w in q.split()]

    def list_(self, name, t, date=True):
        f = self.d / "lists" / name
        f.write_text("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Ubuntu\nSuite: noble-security\n"
                     + (time.strftime("Date: %a, %d %b %Y %H:%M:%S UTC\n", time.gmtime(t)) if date else "") + "MD5Sum:\n")
        os.utime(f, (t, t) if not date else (NOW, NOW))

    def test_a_server_as_it_should_be(self):
        self.list_("archive.ubuntu.com_ubuntu_dists_noble-security_InRelease", NOW - DAY)
        (self.d / "stamps" / "upgrade-stamp").touch()
        f = self.facts()
        self.assertEqual((f["off"], f["refused"], f["waiting"]), ([], None, None))
        self.assertAlmostEqual(f["lists"], NOW - DAY, delta=2)
        self.assertEqual(ou.findings(f, NOW, NOW - 400 * DAY), [])
        self.assertFalse([a for a in self.asked if "upgrade" in a and a.startswith("apt-get")])          # what waits is counted where nobody installs it

    def test_what_is_switched_off_is_named(self):
        (self.d / "tool").unlink()
        self.says["apt-config"] = (0, "on='0'\nlists='1'\n")
        self.says["systemctl"] = (0, RUNS.replace("active\nUnitFileState=enabled\n\n", "inactive\nUnitFileState=masked\n\n"))
        f = self.facts()
        self.assertEqual(f["off"], ["the package unattended-upgrades is not installed", 'APT::Periodic::Enable is "0"',
                                    "APT::Periodic::Unattended-Upgrade is not set", "apt-daily.timer, which looks for them, is masked"])
        self.assertEqual(f["waiting"], 2)
        said, = ou.findings(f, NOW, NOW)
        self.assertEqual((said["severity"], said["title"]), ("medium", "The system's security updates are switched off"))
        self.assertIn(". 2 security updates wait. How to switch them on: docs/runbooks/patching.md", said["detail"])
        self.says["upgrade"] = (0, INST.splitlines()[1])
        self.assertEqual([(x["severity"], "wait" in x["detail"]) for x in ou.findings(self.facts(), NOW, NOW)], [("low", False)])
        self.says["upgrade"] = (0, INST.splitlines()[0])
        self.assertIn(". 1 security update waits. ", ou.findings(self.facts(), NOW, NOW)[0]["detail"])

    def test_a_timer_that_was_only_stopped(self):
        self.says["systemctl"] = (0, RUNS.replace("Id=apt-daily-upgrade.timer\nActiveState=active", "Id=apt-daily-upgrade.timer\nActiveState=inactive"))
        self.assertEqual(self.facts()["off"], ["apt-daily-upgrade.timer, which installs them, is stopped"])
        self.says["systemctl"] = (-1, "")                                 # no answer is not "off"
        self.assertEqual(self.facts()["off"], [])

    def test_an_interval_is_on_as_well(self):
        self.says["apt-config"] = (0, "lists='always'\ninstall='3'\n")
        self.assertEqual(self.facts()["off"], [])

    def test_apt_that_refuses_is_the_first_thing_to_say(self):
        self.says["check"] = (100, TWO_KEYS)
        self.says["apt-config"] = (0, "on='0'\n")
        f = self.facts()
        self.assertEqual(f["refused"], TWO_KEYS.splitlines()[0])
        said, = ou.findings(f, NOW, NOW)
        self.assertEqual((said["severity"], said["do"]), ("high", "sudo apt-get check"))
        self.assertIn("docker.gpg != /etc/apt/keyrings/docker.asc. The daily run ends without a word then. ", said["detail"])
        self.says["check"] = (1, "")
        self.assertEqual(self.facts()["refused"], "apt-get check ended with 1")
        self.says["check"] = (-1, "")                                     # it was not there, or took too long
        self.assertIsNone(self.facts()["refused"])

    def test_nothing_is_asked_while_packages_are_installed(self):
        """Half way through an installation apt says that things are broken."""
        self.says["check"] = (100, "E: Unmet dependencies. Try 'apt --fix-broken install' with no packages (or specify a solution).\n")
        holder = subprocess.Popen([sys.executable, "-I", "-c", "import fcntl, sys\nf = open(sys.argv[1], 'w')\nfcntl.lockf(f, fcntl.LOCK_EX)\nprint('held', flush=True)\nsys.stdin.read()",
                                   str(self.d / "dpkg" / "lock")], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.addCleanup(holder.stdout.close)
        self.assertEqual(holder.stdout.readline(), b"held\n")
        self.assertIsNone(self.facts()["refused"])
        self.assertFalse([a for a in self.asked if "check" in a])
        holder.communicate()
        self.assertIn("Unmet dependencies", self.facts()["refused"])
        with (self.d / "dpkg" / "lock").open("w") as fh:                       # and the look at the lock leaves it free
            fcntl.lockf(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_apt_is_asked_again_only_when_its_answer_can_be_another(self):
        """R14-340: 0.7 s of processor time every hour, two where the updates are off, for the answer it had."""
        f, asked = self.apt({"since": NOW})                    # the first look
        self.assertEqual((asked, f["refused"], f["waiting"]), (["check"], None, None))
        self.assertEqual(self.apt(f), (f, []))
        source, status = self.d / "etc" / "sources.list.d" / "docker.sources", self.d / "status"
        for change in (lambda: source.write_text("Types: deb\nSigned-By: /other\n"),             # an editor writes into the same file
                       lambda: os.utime(source, (NOW - 60, NOW - 60)),                          # and as many characters as before
                       lambda: (self.d / "lists" / "new_Packages").touch(),
                       lambda: status.write_text("Package: x\n"),
                       source.unlink):
            change()
            f, asked = self.apt(f)
            self.assertEqual(asked, ["check"])
            self.assertEqual(self.apt(f), (f, []))

    def test_how_many_wait_is_asked_once_too(self):
        f = self.facts()
        self.says["systemctl"] = (0, RUNS.replace("active", "inactive"))                       # nothing that apt reads changes with it
        f, asked = self.apt(f)
        self.assertEqual((asked, f["waiting"]), (["upgrade"], 2))
        self.assertEqual(self.apt(f), (f, []))
        self.says["upgrade"] = (0, "")
        (self.d / "status").write_text("Package: libc6\n")                                     # they were installed by hand
        f, asked = self.apt(f)
        self.assertEqual((asked, f["waiting"]), (["check", "upgrade"], 0))
        self.assertEqual(self.apt(f), (f, []), "none waits is an answer as well")
        self.says["systemctl"] = (0, RUNS)
        self.assertEqual(self.apt(f)[0]["waiting"], None)

    def test_apt_that_refuses_is_asked_every_hour(self):
        self.says["check"] = (100, TWO_KEYS)
        f = self.facts()
        for _ in range(2):
            f, asked = self.apt(f)
            self.assertEqual((asked, f["refused"].startswith("E: Conflicting values"), f["asked"]), (["check"], True, None))
        self.says["check"] = (-1, "")                                                           # it did not end
        self.assertEqual(self.apt(f)[0]["asked"], None)

    def test_an_installation_that_began_meanwhile(self):
        self.says["check"] = (100, "E: dpkg was interrupted\n")
        with mock.patch.object(ou, "_busy", mock.Mock(side_effect=[False, True])):
            self.assertIsNone(self.facts()["refused"])

    def test_the_age_of_the_lists(self):
        self.list_("deb.debian.org_debian-security_dists_bookworm-security_InRelease", NOW - 30 * DAY)
        self.list_("deb.debian.org_debian_dists_bookworm-updates_InRelease", NOW)
        self.assertAlmostEqual(self.facts()["lists"], NOW - 30 * DAY, delta=2)
        self.list_("mirror.example_ubuntu_dists_noble-security_Release", NOW - 12 * DAY, date=False)
        f = self.facts()
        self.assertAlmostEqual(f["lists"], NOW - 12 * DAY, delta=2)
        said, = ou.findings(f, NOW, NOW - 400 * DAY)
        self.assertEqual((said["severity"], said["title"]), ("high", "No security update of the system was looked up for 12 days"))
        self.assertIn("the newest list on this server: " + time.strftime("%Y-%m-%d", time.gmtime(NOW - 12 * DAY)), said["detail"])

    def test_found_and_not_installed(self):
        self.list_("archive.ubuntu.com_ubuntu_dists_noble-security_InRelease", NOW)
        stamp = self.d / "stamps" / "upgrade-stamp"
        stamp.touch()
        os.utime(stamp, (NOW - 11 * DAY, NOW - 11 * DAY))
        said, = ou.findings(self.facts(), NOW, NOW - 400 * DAY)
        self.assertEqual((said["severity"], said["title"]), ("high", "The system's security updates were not installed for 11 days"))
        os.utime(stamp, (NOW - 9 * DAY, NOW - 9 * DAY))
        self.assertEqual(ou.findings(self.facts(), NOW, NOW - 400 * DAY), [])

    def test_a_new_server_has_time_until_its_first_run(self):
        f = self.facts()
        self.assertEqual((f["lists"], f["installed"]), (None, None))
        self.assertEqual(ou.findings(f, NOW, NOW - 2 * DAY), [])
        said, = ou.findings(f, NOW, NOW - 20 * DAY)
        self.assertIn("for 20 days", said["title"])
        self.assertIn("the newest list on this server: none", said["detail"])
        self.assertEqual(ou.findings(f, NOW), [])

    def test_a_system_without_apt(self):
        with mock.patch.object(ou, "_run", self.run_), mock.patch.object(Path, "exists", lambda p: False):
            self.assertEqual(ou.facts(), {})
        self.assertEqual((ou.findings({}, NOW), self.asked), ([], []))


class Asked(unittest.TestCase):
    def test_a_program_that_is_not_there(self):
        self.assertEqual(ou._run(["/nothing/here"]), (-1, ""))
        self.assertEqual(ou._run([sys.executable, "-I", "-c", "import os, sys; print(os.environ['LC_ALL']); print('E: x', file=sys.stderr); sys.exit(3)"]), (3, "C\nE: x\n"))


class Told(unittest.TestCase):
    """host_watch writes it down as root, once an hour; the doctor, and Bridge, which may not ask apt, read it."""
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        born = mock.patch.object(ou, "MACHINE", Path(t.name, "machine-id"))
        born.start()
        self.addCleanup(born.stop)

    def test_a_server_that_took_over_anothers_state_is_new(self):
        self.assertEqual(ou.seen_since(None, NOW), NOW)
        self.assertEqual(ou.seen_since(NOW - 30 * DAY, NOW), NOW - 30 * DAY)            # no file of that name here: what was written down counts
        ou.MACHINE.write_text("0" * 32)
        os.utime(ou.MACHINE, (NOW - 2 * DAY, NOW - 2 * DAY))
        self.assertEqual(ou.seen_since(NOW - 90 * DAY, NOW), NOW - 2 * DAY)             # the old server's
        self.assertEqual(ou.seen_since(NOW - DAY, NOW), NOW - DAY)
        for wrong in (NOW + DAY, "yesterday"):
            self.assertEqual(ou.seen_since(wrong, NOW), NOW)

    def test_through_the_hourly_look_to_the_doctor(self):
        import doctor
        import hostfacts
        with tempfile.TemporaryDirectory() as d:
            state = Path(d)
            events, asked, now = [], [], [NOW]

            class P:
                PctlError = RuntimeError
                now = staticmethod(lambda: now[0])
                iso = staticmethod(lambda *a: "2026-01-01T00:00:00Z")
                read_lines = staticmethod(lambda *a, **k: [json.dumps({"ts": "2026-01-01T00:00:00Z"})])
                read_json = staticmethod(lambda f, default=None: json.loads(Path(f).read_text()) if Path(f).exists() else default)
                write_atomic = staticmethod(lambda f, text, *a, **k: Path(f).write_text(text))
                host_profile = staticmethod(lambda *a, **k: None)
            ctx = mock.Mock(state=state, event=lambda name, **kw: events.append((name, kw.get("kind"))))
            with mock.patch("hostprofile.quick", return_value={"ts": "x"}), mock.patch("bootpath.facts", return_value={}), \
                    mock.patch.multiple(ou, RELEASE=state / "os-release",
                                        facts=lambda was: asked.append(was) or {"off": [], "refused": None, "lists": None, "installed": None, "asked": "x"}):
                self.assertEqual(hostfacts.host_watch(P, ctx), [])
                self.assertEqual(json.loads((state / "system-updates.json").read_text())["since"], NOW)
                now[0] = NOW + 11 * DAY
                self.assertEqual([x["kind"] for x in hostfacts.host_watch(P, ctx)], ["os_updates"])
                self.assertEqual(json.loads((state / "system-updates.json").read_text())["since"], NOW)
                self.assertIn(("host.degraded", "os_updates"), events)
                self.assertEqual([a.get("asked") for a in asked], [None, "x"], "the next look has what the last one found")
                r = doctor.Run(P, ctx, False)
                doctor._machine(r, {}, {})
                self.assertEqual([(f["severity"], f["actions"][0]["command"]) for f in r.out], [("high", "sudo apt-get update")])
                now[0] = NOW - 5 * DAY                                 # the clock was wrong at the first look
                hostfacts.host_watch(P, ctx)
                self.assertEqual(json.loads((state / "system-updates.json").read_text())["since"], now[0])
                (state / "os-release").write_text(NEXT_LTS)
                self.assertEqual([x["kind"] for x in hostfacts.host_watch(P, ctx)], ["os_release"])
                self.assertEqual(events[-1], ("host.degraded", "os_release"))


NEXT_LTS = 'PRETTY_NAME="Ubuntu 26.04.1 LTS"\nVERSION_ID="26.04"\nVERSION="26.04.1 LTS (Resolute Raccoon)"\nID=ubuntu\nID_LIKE=debian\n'


class OtherRelease(unittest.TestCase):
    """R14-337: the installer refuses a system it does not know, and `do-release-upgrade` brings a server to one."""

    def says(self, text):
        with tempfile.TemporaryDirectory() as t, mock.patch.object(ou, "RELEASE", Path(t) / "os-release"):
            if text is not None:
                ou.RELEASE.write_text(text)
            return ou.other_release()

    def test_the_next_one_is_told(self):
        for text, name in ((NEXT_LTS, "Ubuntu 26.04"), ('ID=debian\nVERSION_ID="13"\n', "Debian 13"), ("ID=debian\n", "Debian (no version)")):
            (x,) = self.says(text)
            self.assertEqual((x["severity"], x["title"]), ("medium", f"This release of the platform does not know the system: {name}"))
            self.assertIn("made for Ubuntu 24.04 and Debian 12", x["detail"])
        for text in ('ID=ubuntu\nVERSION_ID="24.04"\n', "VERSION_ID=12\nID=debian\n", "", "nothing\n", None):
            self.assertEqual(self.says(text), [], text)

    def test_the_installer_goes_by_the_same_list(self):
        """Asked, not read: the installer's own check takes and refuses each system as this module does."""
        def installer(name, version):
            return subprocess.run(["bash", "-c", f". {ROOT}/host/os.sh; os_supported"], env={"ID": name, "VERSION_ID": version, "PATH": os.environ["PATH"]}, timeout=20).returncode == 0
        known = {(k, v) for k, vs in ou.SYSTEMS.items() for v in vs}
        self.assertEqual(len(known), 2)
        for name, version in known | {("ubuntu", "22.04"), ("ubuntu", "26.04"), ("ubuntu", "12"), ("debian", "11"), ("debian", "13"), ("debian", "24.04"), ("fedora", "42"), ("ubuntu", "")}:
            self.assertEqual((installer(name, version), self.says(f"ID={name}\nVERSION_ID={version}\n") == []), ((name, version) in known,) * 2, f"{name} {version}")


if __name__ == "__main__":
    unittest.main()
