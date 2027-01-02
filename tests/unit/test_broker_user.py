"""The console broker as its own user with no capability (A-BROKER-UID step 3b).

What the broker lost by not being root, and where each part went: host control accepts its uid; an app's logs reach
it redacted by root (host control reads the journal and the app's values); untrusted Compose files are rendered as
nobody in a unit of PID 1's, never as the broker's user; the posture's counts and the off-site copy come from root's
records; the proxy's access log is readable through the broker's ACL (the file is made 0640); the ingress tells its
own sockets by their user. The units say so, and bootstrap makes the sockets again and starts the broker after its
access is set. tests/realistic/broker_user_e2e.py runs the broker as that user on a real Docker daemon.
"""
import contextlib
import importlib.util
import io
import json
import os
import pwd
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import asroot  # noqa: E402
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
sys.modules.setdefault("pctl", pctl)
spec.loader.exec_module(pctl)
import brokeraccess as ba  # noqa: E402
import cryptoposture as cp  # noqa: E402
import hostctl as h  # noqa: E402
import ingress  # noqa: E402
import logfollow  # noqa: E402
import logsearch  # noqa: E402
import redaction  # noqa: E402
import roles  # noqa: E402

UNITS = ROOT / "host" / "systemd"
SECRET = "s3cr3t-Value-42"


def unit(name: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in (UNITS / name).read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            k, _, v = line.partition("=")
            out.setdefault(k.strip(), []).append(v.strip())
    return out


def listening(path: str) -> None:
    for _ in range(100):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                probe.connect(path)
            return
        except OSError:
            time.sleep(0.05)


class TheUnits(unittest.TestCase):
    def test_the_broker_runs_as_its_own_user_with_no_capability(self):
        u = unit("paas-console-broker.service")
        self.assertEqual(u.get("User"), ["paas-broker"])
        self.assertEqual(u.get("Group"), ["paas-broker"])
        self.assertEqual(u.get("CapabilityBoundingSet"), [""], "an empty bounding set, not five capabilities")
        self.assertEqual(u.get("AmbientCapabilities"), [""])
        self.assertEqual(u.get("NoNewPrivileges"), ["yes"])

    def test_its_sockets_to_docker_and_systemd_open_for_its_group_only(self):
        for name in ("paas-hostctl.socket", "paas-docker-guard.socket"):
            with self.subTest(name):
                u = unit(name)
                self.assertEqual((u.get("SocketUser"), u.get("SocketGroup"), u.get("SocketMode")),
                                 (["root"], ["paas-broker"], ["0660"]))
                self.assertEqual(u.get("DirectoryMode"), ["0711"], "the group traverses, nobody lists")

    def test_bootstrap_makes_changed_sockets_again_and_starts_the_broker_after_its_access(self):
        b = (ROOT / "host" / "bootstrap.sh").read_text()
        self.assertRegex(b, r'changed_units\+="\$\(basename "\$u"\) "', "which unit files changed")
        loop = b[b.index("for u in paas-docker-guard.socket paas-hostctl.socket; do"):]
        loop = loop[:loop.index("done")]
        self.assertIn('systemctl stop "${u%.socket}.service"', loop, "the service holds the old socket")
        self.assertIn('systemctl restart "$u"', loop)
        early = b[:b.index("pctl broker-access apply")]
        self.assertNotIn("try-restart paas-routes.service paas-console.service paas-console-broker.service", early)
        late = b[b.index("pctl broker-access apply"):]
        self.assertIn("systemctl start paas-console-broker.socket", late)
        # and it is closed from the first change until then: a request a second took it to its start limit (UPG-06)
        self.assertLess(b.index("systemctl stop paas-console-broker.socket paas-console-broker.service"),
                        b.index("pctl broker-access apply"))
        self.assertNotIn("--now paas-console-broker.socket", b)
        self.assertLess(b.index("useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "
                                "paas-broker"), b.index('for u in "$REPO_DIR"/host/systemd/paas-*; do'),
                        "the group exists before its sockets are made")


class Roles(unittest.TestCase):
    def test_the_brokers_user_runs_the_broker_and_nothing_else(self):
        me = SimpleNamespace(pw_name="paas-broker")
        with mock.patch.object(roles.os, "geteuid", return_value=996), mock.patch.object(roles.pwd, "getpwuid",
                                                                                          return_value=me):
            self.assertTrue(roles.own_user_may("broker"))
            for cmd in ("serve", "deploy", "hostctl", "docker-guard", "bridge", "secrets"):
                self.assertFalse(roles.own_user_may(cmd), cmd)
            self.assertEqual(roles.caller()[0], "none", "its role is none, as any other user's")
        with mock.patch.object(roles.os, "geteuid", return_value=1000), \
                mock.patch.object(roles.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="someone")):
            self.assertFalse(roles.own_user_may("broker"))
        with mock.patch.object(roles.os, "geteuid", return_value=0):
            self.assertFalse(roles.own_user_may("broker"), "root needs no exception")

    def test_the_cli_lets_it_through(self):
        import cli
        import pctl as root
        self.addCleanup(cli.bind, cli.pctl)
        cli.bind(root)
        said = io.StringIO()
        with mock.patch.object(root, "caller", return_value=("none", "paas-broker")), \
                mock.patch.object(root, "Ctx", side_effect=root.PctlError("past the role check")), contextlib.redirect_stderr(said):
            with mock.patch.object(root, "own_user_may", return_value=False):
                self.assertEqual(cli.main(["status"]), 77)
            self.assertIn("permission denied", said.getvalue())
            self.assertNotIn("past the role check", said.getvalue())
            with mock.patch.object(root, "own_user_may", return_value=True) as asked:
                self.assertEqual(cli.main(["status"]), 1)
            self.assertIn("past the role check", said.getvalue())
            self.assertEqual(asked.call_args.args, ("status",))


class HostControl(unittest.TestCase):
    def test_the_brokers_uid_is_a_peer_and_no_other(self):
        with mock.patch.object(h.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=996)):
            self.assertEqual(h.peers(), frozenset({0, 996}))
        with mock.patch.object(h.pwd, "getpwnam", side_effect=KeyError("paas-broker")):
            self.assertEqual(h.peers(), frozenset({0}))

    def test_a_peer_not_allowed_is_refused_before_its_request(self):
        a, b = socket.socketpair()
        a.settimeout(10)                      # an answer, or the test fails (never waits for ever)
        try:
            t = threading.Thread(target=h.handle, args=(b,), kwargs={"allowed": frozenset({12345}),
                                                                      "log": lambda m: None})
            t.start()
            r = h._recv(a)
            t.join(5)
            self.assertEqual(r["rc"], 126)
            self.assertIn("only root and the console broker", r["stderr"])
        finally:
            a.close()

    def test_only_an_apps_container_logs_in_one_shape(self):
        """What may be asked of log-follow and log-search: test_laptop, test_logsearch. Nothing else reads the journal, not even as it was asked for up to 0.27."""
        ok = ["journalctl", "--no-pager", "-o", "short-iso", "-n", "200", "CONTAINER_TAG=paas/shop/production/web"]
        for bad in (ok, ok[:6] + ["_SYSTEMD_UNIT=paas-hostctl.service"], ["/usr/bin/journalctl"] + ok[1:], ["journalctl", "-u", "ssh", "-n", "10", "--no-pager", "-o", "cat"],
                    ["/tmp/journalctl"] + ok[1:]):
            with self.subTest(bad=bad), self.assertRaises(h.Refused):
                h.check(bad)

    def _serve(self, follow):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "ctl.sock")
        threading.Thread(target=h.serve, kwargs={"path": path, "idle": 0, "follow": follow, "allowed": frozenset({os.geteuid()})}, daemon=True).start()
        listening(path)
        return path

    ARGV = ["log-follow", "shop", "production", "web", "-", "50", "0"]

    def test_logs_leave_root_redacted(self):
        """With root's own follower: the values the app runs with are out of what crosses the socket."""
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        entry = {"MESSAGE": f"token={SECRET}", "__REALTIME_TIMESTAMP": "1798632000000000", "__CURSOR": "c", "_HOSTNAME": "h", "SYSLOG_IDENTIFIER": "web"}
        (tmp / "journalctl").write_text("#!/bin/sh\ncat <<'X'\n" + json.dumps(entry) + "\nX\n")
        (tmp / "journalctl").chmod(0o755)
        asked = []
        with mock.patch.dict(os.environ, {"PATH": f"{tmp}:{os.environ['PATH']}"}), mock.patch.object(pctl, "load_redactions", lambda ctx, *a: (asked.append(a), redaction.KNOWN.add(SECRET))), \
                mock.patch.object(redaction, "KNOWN", set()):
            r = h.call(self.ARGV, path=self._serve(logfollow.follower(pctl, None)), timeout=5)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(SECRET, r.stdout)
        self.assertIn("token=[REDACTED]", r.stdout)
        self.assertEqual(asked, [("shop", "production")])

    def test_without_redaction_no_logs_and_a_failing_one_shows_none(self):
        r = h.call(self.ARGV, path=self._serve(None), timeout=5)
        self.assertEqual((r.returncode, r.stdout), (126, ""))
        self.assertIn("no redaction", r.stderr)
        r = h.call(self.ARGV, path=self._serve(mock.Mock(side_effect=OSError(f"cannot read the secrets {SECRET}"))), timeout=5)
        self.assertEqual((r.returncode, r.stdout), (1, ""))
        self.assertNotIn(SECRET, r.stderr)

    @asroot.needed("it becomes another user")
    @unittest.skipUnless(shutil.which("setpriv"), "needs setpriv")
    def test_another_user_reaches_it_only_when_it_is_the_brokers(self):
        tmp = tempfile.mkdtemp(dir="/var/tmp")
        self.addCleanup(shutil.rmtree, tmp, True)
        os.chmod(tmp, 0o711)
        path = os.path.join(tmp, "ctl.sock")
        real_run = subprocess.run              # the clients start for real; only the helper's own run is faked
        p = mock.patch.object(h.subprocess, "run", side_effect=lambda argv, **kw: subprocess.CompletedProcess(
            argv, 0, "active\n", ""))
        threading.Thread(target=h.serve, kwargs={"path": path, "idle": 0, "allowed": frozenset({0, 65534})},
                         daemon=True).start()
        listening(path)
        os.chmod(path, 0o666)
        lib = os.path.join(tmp, "lib")          # a copy the other users can read: the checkout may sit in a home
        os.mkdir(lib, 0o755)                     # they cannot enter (GitHub's runner: /home/runner is 0750)
        os.chmod(lib, 0o755)
        shutil.copy(ROOT / "pctl" / "hostctl.py", lib)
        os.chmod(os.path.join(lib, "hostctl.py"), 0o644)
        client = ("import sys; sys.path.insert(0, %r); import hostctl; "
                  "r = hostctl.call(['systemctl', 'is-active', 'paas-tunnel.service'], path=%r, timeout=5); "
                  "print(r.returncode, r.stderr.strip())") % (lib, path)
        with p:
            ok = real_run(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", sys.executable, "-I",
                                 "-c", client], capture_output=True, text=True, timeout=30)
            no = real_run(["setpriv", "--reuid=65533", "--regid=65533", "--clear-groups", sys.executable, "-I",
                                 "-c", client], capture_output=True, text=True, timeout=30)
        self.assertTrue(ok.stdout.startswith("0"), ok.stdout + ok.stderr)
        self.assertTrue(no.stdout.startswith("126"), no.stdout + no.stderr)
        self.assertIn("only root and the console broker", no.stdout)

    def test_pctl_hostctl_serve_hands_it_roots_redaction(self):
        import cmd_platform
        ctx, p = object(), mock.Mock()
        with mock.patch.object(cmd_platform, "pctl", p), mock.patch.object(h, "serve", return_value=3) as serve, \
                mock.patch.object(logfollow, "follower") as follower, mock.patch.object(logsearch, "finder") as finder:
            self.assertEqual(cmd_platform.cmd_hostctl(ctx, SimpleNamespace(idle=9), None, "admin", "root"), 3)
        follower.assert_called_once_with(p, ctx)
        finder.assert_called_once_with(p, ctx)
        serve.assert_called_once_with(idle=9, find=finder.return_value, follow=follower.return_value)


class Logs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        conf = t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nrepo_dir = "{t}/repo"\n'
                        f'domain = "poc.test"\nage_identity = "{t}/keys/host.agekey"\n')
        self.ctx = pctl.Ctx(conf)
        rid = "a" * 64
        env = self.ctx.env_dir("shop", "production")
        env.mkdir(parents=True)
        (env / "active.json").write_text(json.dumps({"release": rid}))
        d = self.ctx.run / "secrets" / f"shop-production-{rid[:12]}"
        d.mkdir(parents=True)
        (d / "API_KEY").write_text(SECRET)
        pctl._KNOWN_SECRETS.discard(SECRET)
        self.addCleanup(pctl._KNOWN_SECRETS.discard, SECRET)
        self.addCleanup(self.tmp.cleanup)

    def test_in_the_broker_logs_come_from_host_control_and_no_secret_file_is_read(self):
        calls = []

        def call(argv, **kw):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, json.dumps({"lines": ["2026-12-15 web: token=[REDACTED]"], "after": "@1.000000", "busy": False}), "")
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1", "PAAS_HOSTCTL": "/run/paas-hostctl/ctl.sock"}), \
                mock.patch.object(h, "call", side_effect=call), \
                mock.patch.object(pctl, "tmpfs_redactions", side_effect=AssertionError("read the app's secrets")), \
                mock.patch.object(pctl, "run", side_effect=AssertionError("ran journalctl itself")):
            lines = pctl.read_logs(self.ctx, "shop", "production", "web", 50)
        self.assertEqual(lines, ["2026-12-15 web: token=[REDACTED]"])
        self.assertEqual(calls, [["log-follow", "shop", "production", "web", "-", "50", "0"]])
        h.check(calls[0])                         # the shape host control allows

    def test_a_refusal_is_said_not_shown_as_no_logs(self):
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1", "PAAS_HOSTCTL": "/x.sock"}), \
                mock.patch.object(h, "call", return_value=subprocess.CompletedProcess([], 126, "", "hostctl: refused")):
            with self.assertRaises(pctl.PctlError) as e:
                pctl.read_logs(self.ctx, "shop", "production", "web", 50)
        self.assertIn("refused", str(e.exception))

    def test_roots_redactor_takes_the_running_values_out(self):
        run = logfollow.follower(pctl, self.ctx)
        with mock.patch.object(logfollow, "_read", return_value=[([f"web: token={SECRET}"], "c1"), (["web: ok"], "c2")][::-1]):
            out = run("shop", "production", "web", None, 5, 0)
        self.assertEqual(out["lines"], ["web: token=[REDACTED]", "web: ok"])
        with self.assertRaises(pctl.PctlError):
            run("../etc", "production", "web", None, 5, 0)

    def test_load_redactions_reads_nothing_in_the_broker(self):
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}), \
                mock.patch.object(pctl, "tmpfs_redactions", side_effect=AssertionError("read")):
            pctl.load_redactions(self.ctx, "shop", "production")

    def test_mcp_logs_go_the_same_way(self):
        import mcptools
        import starter
        asked = []

        def journal(ctx, *a):
            asked.append(a)
            return "one\npassword=hunter2hunter2\n"
        with mock.patch.multiple(pctl, app_journal=journal, redact=lambda s: s.replace("hunter2hunter2", "[redacted]"),
                                 run=mock.Mock(side_effect=AssertionError("a command of its own"))), mock.patch.object(starter, "known"):
            got = mcptools.tools(pctl, None, "read")["app_logs"][2]({"app": "shop", "env": "production", "service": "web", "lines": 9000})
        self.assertEqual(asked, [("shop", "production", "web", 500, "cat")])
        self.assertEqual(got["lines"], ["one", "password=[redacted]"])


class Parser(unittest.TestCase):
    def test_the_broker_renders_as_nobody_in_pid1s_unit_never_as_its_own_user(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        src = tmp / "app"
        src.mkdir()
        (src / "compose.yaml").write_text("services: {}\n")
        (tmp / "sbx").mkdir()
        broker = 996 if os.geteuid() == 0 else os.geteuid()
        if os.geteuid() == 0:                  # the parse directory is the (pretend) broker's own
            os.chown(tmp / "sbx", 996, 996)
        seen = []
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1", "PAAS_SANDBOX_DIR": str(tmp / "sbx")}), \
                mock.patch.object(pctl, "run", side_effect=lambda cmd, **kw: (seen.append(cmd), SimpleNamespace(
                    stdout="{}"))[1]), \
                mock.patch.object(pctl.os, "geteuid", return_value=broker), \
                mock.patch.object(shutil, "which", return_value="/usr/bin/systemd-run"):
            self.assertEqual(pctl.sandboxed(["docker", "compose", "config"], src), "{}")
        cmd = seen[0]
        self.assertEqual(cmd[:2], ["systemd-run", "--wait"])
        for prop in ("User=65534", "Group=65534", "NoNewPrivileges=yes", "PrivateNetwork=yes"):
            self.assertIn(prop, cmd)
        self.assertEqual(cmd[-3:], ["docker", "compose", "config"])

    def test_the_broker_reads_drift_it_does_not_compute_it(self):
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}), \
                mock.patch.object(pctl.os, "geteuid", return_value=996), \
                mock.patch.object(pctl, "drift", side_effect=AssertionError("computed drift")), \
                mock.patch.object(pctl, "cached_only", return_value=None):
            self.assertEqual(pctl.drift_cached(SimpleNamespace(), 120), {"issues": [], "pending": True})


class RootsRecords(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)

    def write(self, p, data):
        Path(p).parent.mkdir(parents=True, exist_ok=True)
        Path(p).write_text(data)

    def test_the_posture_counts_come_from_root_in_the_broker(self):
        with mock.patch.object(cp, "_age_files", return_value=7), \
                mock.patch.object(cp, "_wg_facts", return_value={"up": True, "peers": 2, "psk": 2}):
            self.assertTrue(cp.record_host(self.d, self.write, time.time(), "paas-wg"))
            self.assertFalse(cp.record_host(self.d, self.write, time.time(), "paas-wg"), "hourly is enough")
        rec = json.loads((self.d / cp.HOST_RECORD).read_text())
        self.assertEqual(set(rec), {"t", "age_files", "wg"}, "counts only, never a name")
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}), \
                mock.patch.object(cp, "_age_files", side_effect=AssertionError("listed /etc/paas")), \
                mock.patch.object(cp, "_wg_facts", side_effect=AssertionError("asked WireGuard")):
            self.assertEqual(cp.secrets_item(self.d)["evidence"], "7 encrypted files")
            w = cp.wg_item(SimpleNamespace(IFACE="paas-wg"), self.d)
            self.assertEqual(w["class"], "symmetric")
            self.assertIn("2 of 2 devices", w["mechanism"])
            self.assertIn("root's reading", w["evidence"])

    def test_without_a_fresh_record_the_broker_says_so(self):
        self.write(self.d / cp.HOST_RECORD, json.dumps({"t": time.time() - 3 * 3600, "age_files": 7, "wg": {}}))
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}):
            self.assertIn("not counted", cp.secrets_item(self.d)["evidence"])
            self.assertIn("unknown", cp.wg_item(SimpleNamespace(IFACE="paas-wg"), self.d)["mechanism"])

    def test_root_still_measures_itself(self):
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": ""}), mock.patch.object(cp, "_age_files", return_value=3), \
                mock.patch.object(cp, "_wg_facts", return_value={"up": True, "peers": 1, "psk": 0}):
            self.assertEqual(cp.secrets_item(self.d)["evidence"], "3 encrypted files")
            self.assertEqual(cp.wg_item(SimpleNamespace(IFACE="paas-wg"), self.d)["class"], "harvest-risk")

    def test_metrics_collect_writes_the_record(self):
        import brokeraccess
        import loglost
        import samples
        p = SimpleNamespace(now=lambda: 1000.0, write_atomic=self.write, in_broker=lambda: False,
                            status=lambda ctx: {"host": {"mem_total": 2, "mem_available": 1, "load": [0.1]}, "apps": []})
        ctx = SimpleNamespace(state=self.d, cfg={})
        with mock.patch.object(samples, "root_db", return_value=self.d / "samples.db"), \
                mock.patch.object(cp, "record_host") as host, mock.patch.object(brokeraccess, "record") as access, \
                mock.patch.object(loglost, "record") as lost:
            samples.collect(p, ctx)
            self.assertEqual((host.call_count, lost.call_count, access.call_count), (1, 1, 1))
            p.in_broker = lambda: True                        # what the broker lacks is root's to say
            samples.collect(p, ctx)
            self.assertEqual((host.call_count, lost.call_count, access.call_count), (2, 2, 1))


class Offsite(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        (t / "offsite").mkdir()
        self.status = t / "offsite" / "status.json"
        at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 3600))
        self.status.write_text(json.dumps({"state": "delivered", "at": at, "bytes": 9, "name": "v.age",
                                           "where": "Telegram", "token": "never-copied"}))
        conf = t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nrepo_dir = "{t}/repo"\n'
                        f'domain = "poc.test"\noffsite_status = "{self.status}"\nbackup_env = "{t}/none.env"\n')
        self.ctx = pctl.Ctx(conf)
        self.addCleanup(self.tmp.cleanup)

    def test_the_broker_shows_roots_copy_of_the_add_ons_status(self):
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": ""}):
            facts = pctl.record_backup_facts(self.ctx)
        self.assertEqual(set(facts["offsite_status"]), {"state", "at", "bytes", "name", "where"}, "only what it reads")
        os.chmod(self.status, 0)                    # as the broker's user meets the add-on's file
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}), \
                mock.patch.object(pctl, "offsite_status", side_effect=AssertionError("read the add-on's file")):
            copy = pctl.offsite_copy(self.ctx)
        self.assertEqual((copy or {}).get("where"), "Telegram")


class ProxyLog(unittest.TestCase):
    def test_the_broker_reads_the_proxys_log_directory(self):
        ctx = SimpleNamespace(state=Path("/s"), run=Path("/r"), build_root=Path("/b"), etc_dir=Path("/e"))
        self.assertIn((ba.EDGE_LOGS, "r", True), ba.plan(ctx))
        self.assertEqual(ba.EDGE_LOGS, pctl.EDGE_ACCESS_LOG.parent)
        self.assertIn(ba.EDGE_LOGS, ba.readable_trees(ctx))
        self.assertNotIn(ba.EDGE_LOGS, ba.shared_trees(ctx), "read, never written")

    def test_the_proxy_makes_its_log_0640(self):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        conf = Path(t) / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\ndomain = "poc.test"\n')
        w = pctl.render_caddy(pctl.Ctx(conf), {})["logging"]["logs"]["access"]["writer"]
        self.assertEqual(w.get("mode"), "0640")


class TheDoctor(unittest.TestCase):
    """The broker's user cannot walk root's trees: root's metrics run records `pctl broker-access check` hourly and
    the doctor (in Bridge and `pctl doctor`) reads the record."""
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.ctx = SimpleNamespace(state=self.d)
        self.writes = []

    def write(self, path, text):
        self.writes.append(path)
        Path(path).write_text(text)

    def rec(self, problems, t=1000.0, group=True):
        (self.d / ba.RECORD).write_text(json.dumps({"t": t, "group": group, "problems": problems}))

    def test_root_records_what_check_finds_at_most_hourly(self):
        miss = [{"path": "/var/lib/paas/events.jsonl", "needs": "rw", "why": "no entry for the broker"}]
        with mock.patch.object(ba, "gid", return_value=995), mock.patch.object(ba, "check", return_value=miss) as c:
            self.assertTrue(ba.record(self.ctx, self.write, 1000.0))
            self.assertFalse(ba.record(self.ctx, self.write, 1000.0 + 1800))
            self.assertTrue(ba.record(self.ctx, self.write, 1000.0 + 3700))
        self.assertEqual(c.call_count, 2)
        self.assertEqual(c.call_args.kwargs.get("limit"), 20)
        self.assertEqual(json.loads((self.d / ba.RECORD).read_text())["problems"], miss)

    def test_an_entry_that_must_not_be_there_is_high_a_missing_one_medium(self):
        self.rec([{"path": "/run/paas/secrets/shop-production-0123", "needs": "none", "why": "excluded"},
                  {"path": "/var/lib/paas/events.jsonl", "needs": "rw", "why": "no entry for the broker"}])
        f = {x["severity"]: x for x in ba.findings(self.ctx, 1000.0 + 60)}
        self.assertEqual(set(f), {"high", "medium"})
        self.assertIn("/run/paas/secrets/shop-production-0123", f["high"]["observations"][0])
        self.assertIn("events.jsonl (rw)", f["medium"]["observations"][0])
        self.assertTrue(all(x["action"].startswith("pctl broker-access apply") for x in f.values()))

    def test_no_user_is_high_nothing_found_is_nothing(self):
        self.rec([], group=False)
        self.assertEqual([x["severity"] for x in ba.findings(self.ctx, 1060.0)], ["high"])
        self.rec([])
        self.assertEqual(ba.findings(self.ctx, 1060.0), [])

    def test_an_old_or_missing_record_claims_nothing(self):
        self.assertEqual(ba.findings(self.ctx, 1000.0), [])
        self.rec([{"path": "/x", "needs": "r", "why": "?"}])
        self.assertEqual(ba.findings(self.ctx, 1000.0 + ba.RECORD_FRESH + 1), [])
        (self.d / ba.RECORD).write_text("{not json")
        self.assertEqual(ba.findings(self.ctx, 1000.0), [])

    def test_a_link_at_the_record_is_not_followed(self):
        (self.d / "elsewhere.json").write_text(json.dumps({"t": 1000.0, "group": False, "problems": []}))
        os.symlink(self.d / "elsewhere.json", self.d / ba.RECORD)
        import safefs
        with mock.patch.object(safefs, "UNTRUSTED", {self.d}):
            self.assertEqual(ba.findings(self.ctx, 1060.0), [])



class Ingress(unittest.TestCase):
    SS = ("LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* uid:61234 ino:1 sk:6 cgroup:/system.slice/paas-ingress.service <->\n"
          "LISTEN 0 4096 [::]:80 [::]:* ino:2 sk:7 <->\n")

    def test_the_ingress_is_known_by_its_user_where_its_process_is_not_visible(self):
        f = ingress.listeners(self.SS, user_of=lambda u: "paas-ingress" if u == "61234" else None)
        self.assertEqual([(x["port"], x["user"]) for x in f], [(443, "paas-ingress"), (80, "root")])
        self.assertEqual([x["port"] for x in ingress.in_the_way(f, [], "active")], [80])
        self.assertEqual([x["port"] for x in ingress.in_the_way(f, [], "inactive")], [443, 80])

    def test_only_root_asks_ss_for_processes(self):
        with mock.patch.object(ingress.os, "geteuid", return_value=996):
            self.assertEqual(ingress.ss_argv(), ["ss", "-Htlne"])
        with mock.patch.object(ingress.os, "geteuid", return_value=0):
            self.assertEqual(ingress.ss_argv(), ["ss", "-Htlnpe"])

    def test_the_broker_reads_the_sign_in_host_itself(self):
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}), \
                mock.patch.object(ingress.os, "geteuid", return_value=996):
            import weblogin
            with mock.patch.object(weblogin, "load", return_value={"host": "bridge.example.org", "enabled": True}):
                self.assertEqual(ingress.console_host({"direct_https_console": True}, Path("/nonexistent")),
                                 "bridge.example.org")


if __name__ == "__main__":
    unittest.main()
