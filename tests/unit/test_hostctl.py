"""The broker's host-control helper (pctl/hostctl.py): what Bridge may ask systemd for, and nothing else."""
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import hostctl as h  # noqa: E402

PCTL = "/usr/local/sbin/pctl"


class Allowed(unittest.TestCase):
    """Every shape the broker's code really sends (console, onboarding, appsettings, composeimport, jobs, the parser
    sandbox, the build VM) passes."""

    def test_the_brokers_own_calls_pass(self):
        for argv in (
            ["systemctl", "is-active", "paas-tunnel.service"],
            ["systemctl", "is-active", "-q", "docker"],
            ["systemctl", "show", "-p", "Id,UnitFileState,ActiveState,Result,LastTriggerUSec", "paas-backup.timer"],
            ["systemctl", "list-timers", "--all", "--output=json", "paas-*.timer"],
            ["systemctl", "start", "--no-block", "paas-build.service"],
            ["systemctl", "stop", "paas-console.service", "paas-console-broker.service"],
            ["systemctl", "enable", "--now", "paas-wg.service"],
            ["systemctl", "daemon-reload"],
            ["systemd-run", "--unit=paas-catalog-kuma-a1b2c3", "--collect", "--quiet", "--description", "fetch Kuma",
             PCTL, "catalog", "fetch", "uptime-kuma"],
            ["systemd-run", "--unit=paas-launch-shop-a1b2c3", "--collect", "--quiet", PCTL, "reconcile"],
            ["systemd-run", "--unit=paas-import-x", "--collect", "--quiet", "--description", "import x", PCTL,
             "import", "finish", "shop"],
            ["systemd-run", "--wait", "--pipe", "--quiet", "--collect", "--service-type=exec", "--description",
             "server settings from Bridge by owner", PCTL, "--json", "config", "set", "keep_releases=7"],
            ["systemd-run", "--no-block", "--collect", "--quiet", "--unit=paas-job-shop-prod-report-202612111900",
             "--description=scheduled job shop/prod/report", "--property=After=docker.service",
             "--property=Requires=docker.service", "--property=RuntimeMaxSec=720", "--property=NoNewPrivileges=yes",
             "--property=ProtectHome=yes", "--property=PrivateTmp=yes", "--property=UMask=0077",
             "--setenv=DOCKER_CONFIG=/etc/paas/docker", "--setenv=HOME=/var/lib/paas-home", "--setenv=PYTHONNOUSERSITE=1",
             PCTL, "jobs", "exec", "shop", "prod", "report", "--slot", "29447340", "--trigger", "manual:owner"],
            ["systemd-run", "--wait", "--pipe", "--quiet", "--collect", "--service-type=exec", "-p", "User=65534",
             "-p", "Group=65534", "-p", "NoNewPrivileges=yes", "-p", "PrivateNetwork=yes", "-p", "PrivateTmp=yes",
             "-p", "ProtectSystem=full", "-p", "ProtectHome=yes", "-p", "MemoryMax=256M", "-p", "TasksMax=64",
             "-p", "CPUQuota=100%", "-p", "RuntimeMaxSec=60", "--working-directory=/run/paas-sandbox/tmpab12",
             "--setenv=PATH=/usr/bin:/bin", "--setenv=HOME=/nonexistent", "--", "docker", "compose", "config"],
            ["systemd-run", "--scope", "--quiet", "--collect", "-p", "MemoryMax=256M", "-p", "TasksMax=64",
             "-p", "CPUQuota=100%", "setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs",
             "--", "docker", "compose", "config"],
            ["systemd-run", "--unit=paas-build-vm", "--collect", "--quiet", "--description=PaaS build VM",
             "-p", "User=paas-build", "-p", "Group=paas-build", "-p", "SupplementaryGroups=kvm", "-p", "MemoryMax=3000M",
             "-p", "NoNewPrivileges=yes", "-p", "CapabilityBoundingSet=", "-p", "ReadWritePaths=/var/lib/paas-build/run",
             "-p", "DeviceAllow=/dev/kvm rw", "qemu-system-x86_64", "-m", "2048"],
        ):
            with self.subTest(argv=argv[:4]):
                h.check(argv)


class Refused(unittest.TestCase):
    def no(self, argv, why=""):
        with self.assertRaises(h.Refused) as cm:
            h.check(argv)
        self.assertIn(why, str(cm.exception))

    def test_systemctl_stays_on_patuvras_units(self):
        self.no(["systemctl", "start", "ssh.service"], "not one of the platform's")
        self.no(["systemctl", "restart", "docker"], "not one of the platform's")
        self.no(["systemctl", "stop", "paas-docker-guard.socket"], "cannot be changed")
        self.no(["systemctl", "disable", "--now", "paas-hostctl.socket"], "cannot be changed")
        self.no(["systemctl", "edit", "paas-x.service"], "not allowed")
        self.no(["systemctl", "set-property", "paas-x.service", "CPUQuota=1%"], "not allowed")
        self.no(["systemctl", "link", "/tmp/evil.service"], "not allowed")
        self.no(["systemctl", "--root=/", "start", "paas-x"], "option")
        self.no(["systemctl", "start"], "needs a unit")
        self.no(["systemctl", "start", "paas-../../x"], "")

    def test_root_commands_are_only_patuvras_background_tasks(self):
        self.no(["systemd-run", "/bin/sh", "-c", "id"], "may not run as root")
        self.no(["systemd-run", "--unit=paas-x", PCTL, "backup", "run"], "may not be started")
        self.no(["systemd-run", PCTL, "reconcile", "--force"], "may not be started")
        self.no(["systemd-run", PCTL, "catalog", "fetch", "../x"], "may not be started")
        self.no(["systemd-run", "--setenv=PYTHONPATH=/var/lib/paas", PCTL, "reconcile"], "no environment")
        self.no(["systemd-run", "--setenv=PAAS_CONF=/var/lib/paas/evil.toml", PCTL, "reconcile"], "no environment")
        self.no(["systemd-run", "-p", "ExecStartPre=/bin/sh", PCTL, "reconcile"], "property")
        self.no(["systemd-run", "-p", "User=root", "-p", "NoNewPrivileges=yes", "sh"], "unprivileged")
        self.no(["systemd-run", "-p", "User=0", "-p", "NoNewPrivileges=yes", "sh"], "unprivileged")
        self.no(["systemd-run", "--uid=0", PCTL, "reconcile"], "option")
        self.no(["systemd-run", "--unit=sshd", PCTL, "reconcile"], "the platform's")
        self.no(["systemd-run", "--unit=paas-docker-guard", PCTL, "reconcile"], "the platform's")
        self.no(["systemd-run", "--working-directory=/etc", "-p", "User=65534", "-p", "NoNewPrivileges=yes", "sh"],
                "sandbox")

    def test_FIX_a_root_command_gets_no_working_directory(self):
        """0.24: the broker could start a root pctl in a directory it chose (/tmp is shared without PrivateTmp)."""
        h.check(["systemd-run", "--wait", PCTL, "reconcile"])
        self.no(["systemd-run", "--working-directory=/tmp/planted", PCTL, "reconcile"], "working directory")
        self.no(["systemd-run", "--working-directory=/run/paas-sandbox/x", PCTL, "reconcile"], "working directory")

    def test_unprivileged_commands_cannot_regain_privileges(self):
        base = ["systemd-run", "-p", "User=65534", "-p", "NoNewPrivileges=yes"]
        h.check(base + ["sh", "-c", "anything as nobody"])
        self.no(["systemd-run", "-p", "User=65534", "sh"], "NoNewPrivileges")
        self.no(base + ["-p", "SupplementaryGroups=docker", "sh"], "group docker")
        self.no(base + ["-p", "Group=disk", "sh"], "group disk")
        self.no(base + ["-p", "AmbientCapabilities=CAP_SYS_ADMIN", "sh"], "not allowed")
        self.no(base + ["-p", "CapabilityBoundingSet=CAP_SYS_ADMIN", "sh"], "no capability")
        self.no(base + ["-p", "PermissionsStartOnly=yes", "sh"], "not allowed")
        self.no(base + ["--setenv=LD_PRELOAD=/tmp/x.so", "sh"], "environment")
        self.no(["systemd-run", "-p", "User=someadmin", "-p", "NoNewPrivileges=yes", "sh"], "unprivileged")
        self.no(["systemd-run", "--scope", "sh"], "--scope")
        self.no(["systemd-run", "--scope", "setpriv", "--reuid=0", "--no-new-privs", "--clear-groups", "sh"], "--scope")

    def test_other_programs_are_not_handled(self):
        self.no(["docker", "ps"], "not handled")
        self.no(["/tmp/systemctl", "start", "paas-x"], "not handled")
        self.no([], "malformed")
        self.no(["systemctl", "start", "paas-x\x00"], "malformed")


class Wire(unittest.TestCase):
    def test_round_trip_and_client_routing(self):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "ctl.sock")
        ran = []
        real_run = subprocess.run

        def fake_run(argv, **kw):
            if argv and argv[0] in ("systemctl", "systemd-run"):
                ran.append((argv, kw.get("env")))
                return subprocess.CompletedProcess(argv, 0, "active\n", "")
            return real_run(argv, **kw)

        with mock.patch.object(h.subprocess, "run", side_effect=fake_run):
            threading.Thread(target=h.serve, kwargs={"path": path, "idle": 0, "allowed": frozenset({os.geteuid()})}, daemon=True).start()
            import socket
            for _ in range(100):             # listening, not only bound (the path exists between bind and listen)
                try:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                        probe.connect(path)
                    break
                except OSError:
                    time.sleep(0.05)
            r = h.call(["systemctl", "is-active", "paas-tunnel.service"], path=path, env={"TZ": "UTC"})
            self.assertEqual((r.returncode, r.stdout), (0, "active\n"))
            self.assertEqual(ran[-1][1], {"PATH": h.SAFE_PATH, "LANG": "C.UTF-8", "TZ": "UTC"})   # no caller env
            r = h.call(["systemctl", "start", "ssh"], path=path)
            self.assertEqual(r.returncode, 126)
            self.assertIn("not one of the platform's", r.stderr)
            self.assertEqual(len(ran), 1)

    def test_nobody_else_is_answered(self):
        """The socket's own directory keeps others out; the peer's account is asked all the same."""
        import socket
        self.assertIn(0, h.peers())
        for allowed, answered in (({os.geteuid()}, True), ({os.geteuid() + 1}, False)):
            a, b = socket.socketpair()
            ran = []
            with a, mock.patch.object(h.subprocess, "run", side_effect=lambda argv, **kw: (ran.append(argv), subprocess.CompletedProcess(argv, 0, "active\n", ""))[1]):
                h._send(a, {"argv": ["systemctl", "is-active", "paas-tunnel.service"]})
                h.handle(b, log=lambda *x: None, allowed=frozenset(allowed))
            self.assertEqual(bool(ran), answered, allowed)


if __name__ == "__main__":
    unittest.main()
