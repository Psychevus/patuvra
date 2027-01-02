"""Notifications (pctl/notify.py, `pctl notify`): formats by address, what the message says, that the address
is never shown whole, that platform.toml keeps every other setting, and a real send to a loopback receiver.
Run: python3 -m unittest discover -s tests/unit -v"""
import http.server
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import asroot  # noqa: E402
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import notify  # noqa: E402


class Pure(unittest.TestCase):
    def test_the_format_follows_the_address_unless_set(self):
        self.assertEqual(notify.format_for("https://ntfy.sh/abc"), "ntfy")
        self.assertEqual(notify.format_for("https://ntfy.example.org/abc"), "ntfy")
        self.assertEqual(notify.format_for("https://hooks.slack.com/services/T/B/x"), "slack")
        self.assertEqual(notify.format_for("https://discord.com/api/webhooks/1/x"), "discord")
        self.assertEqual(notify.format_for("https://alerts.example.org/hook"), "json")
        self.assertEqual(notify.format_for("https://alerts.example.org/hook", "slack"), "slack")   # Mattermost and friends
        with self.assertRaises(notify.NotifyError):
            notify.format_for("https://x.example/y", "email")

    def test_only_https_or_this_machine(self):
        self.assertEqual(notify.check_url(" https://ntfy.sh/t "), "https://ntfy.sh/t")
        self.assertEqual(notify.check_url("http://127.0.0.1:8090/t"), "http://127.0.0.1:8090/t")
        for bad in ("http://ntfy.sh/t", "ftp://x/y", "https://", "ntfy.sh/t", "file:///etc/passwd"):
            with self.assertRaises(notify.NotifyError, msg=bad):
                notify.check_url(bad)

    def test_the_address_is_never_shown_whole(self):
        secret = "T00000000/B00000000/" + "x" * 24
        shown = notify.shown("https://hooks.slack.com/services/" + secret)
        self.assertNotIn("services", shown)
        self.assertNotIn("x" * 5, shown)
        self.assertEqual(shown, "https://hooks.slack.com/…xxxx")
        self.assertEqual(notify.shown("https://ntfy.sh/ab"), "https://ntfy.sh/…")

    def test_a_message_says_what_happened_where_and_why(self):
        title, text, prio = notify.message({"event": "deploy.failed", "app": "shop", "env": "production",
                                            "reason": "health check failed"}, "North Harbour")
        self.assertEqual((title, text, prio), ("North Harbour: Deploy failed", "shop/production - health check failed", "high"))
        title, text, _ = notify.message({"event": "autodeploy.deployed", "app": "shop", "env": "production", "subject": "Fix footer"})
        self.assertEqual((title, text), ("New version live", "shop/production - Fix footer"))
        self.assertEqual(notify.message({"event": "watchdog.giveup", "app": "a", "env": "b"})[2], "urgent")

    def test_each_format_sends_what_its_receiver_expects(self):
        rec = {"event": "backup.failed", "error": "repository locked", "token": "s3cret"}
        red = lambda s: s.replace("s3cret", "[redacted]")                      # noqa: E731
        r = notify.request("https://ntfy.sh/t", "ntfy", rec, "Inst", red)
        self.assertEqual((r.data.decode(), r.get_header("Title"), r.get_header("Priority"), r.get_header("Tags")),
                         ("repository locked", "Inst: Backup failed", "high", "warning"))
        r = notify.request("https://hooks.slack.com/services/x", "slack", rec, None, red)
        self.assertEqual(json.loads(r.data), {"text": "*Backup failed*\nrepository locked"})
        r = notify.request("https://discord.com/api/webhooks/1/x", "discord", rec, None, red)
        self.assertEqual(json.loads(r.data)["allowed_mentions"], {"parse": []})    # an event never pings @everyone
        r = notify.request("https://a.example/h", "json", rec, None, red)
        self.assertEqual((json.loads(r.data)["token"], r.get_header("Title")), ("[redacted]", "paas: backup.failed"))

    def test_editing_the_config_moves_only_the_two_keys(self):
        text = '# mine\n[platform]\ndomain = "a.example"   # keep\nnotify_url = ""\n\n[policy]\nallow = ["x"]\n'
        out, changed = notify.edit_conf(text, "https://ntfy.sh/t", "")
        self.assertEqual(changed, ["notify_url"])
        self.assertIn('domain = "a.example"   # keep', out)
        self.assertIn('notify_url = "https://ntfy.sh/t"', out)
        self.assertTrue(out.startswith("# mine\n"))
        out2, changed = notify.edit_conf(out, "https://ntfy.sh/t", "ntfy")
        self.assertEqual(changed, ["notify_format"])
        self.assertLess(out2.index("notify_format"), out2.index("[policy]"))
        self.assertEqual(notify.edit_conf(out2, "https://ntfy.sh/t", "ntfy")[1], [])


class Findings(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        conf = Path(self.tmp.name) / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.tmp.name}/state"\nrun_dir = "{self.tmp.name}/run"\n'
                        'memory_budget = "1g"\ndomain = "poc.test"\n')
        self.ctx = pctl.Ctx(conf)
        self.ctx.state.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        self.tmp.cleanup()

    def events(self, kind):
        return [e for e in pctl.read_events(self.ctx, 100) if e.get("event") == kind]

    def test_a_serious_finding_is_told_once_a_day_and_its_end_once(self):
        disk = {"severity": "high", "title": "Disk is almost full", "observations": ["93% used, 2.1 GiB free"],
                "actions": [{"command": "pctl gc --apply", "risk": "changes-state"}]}
        minor = {"severity": "medium", "title": "No successful backup recorded", "observations": ["x"]}
        t0 = 1_800_000_000
        r = pctl.alert_findings(self.ctx, [disk, minor], at=t0)
        self.assertEqual((r["sent"], r["open"]), (["Disk is almost full"], ["Disk is almost full"]))
        self.assertEqual(pctl.alert_findings(self.ctx, [disk], at=t0 + 3600)["sent"], [])            # an hour later: quiet
        self.assertEqual(pctl.alert_findings(self.ctx, [disk], at=t0 + 25 * 3600)["sent"], ["Disk is almost full"])
        r = pctl.alert_findings(self.ctx, [minor], at=t0 + 26 * 3600)
        self.assertEqual((r["resolved"], r["open"]), (["Disk is almost full"], []))
        self.assertEqual(pctl.alert_findings(self.ctx, [minor], at=t0 + 27 * 3600)["resolved"], [])
        ev = self.events("doctor.finding")
        self.assertEqual(len(ev), 2)
        self.assertEqual((ev[0]["detail"], ev[0]["next"]), ("93% used, 2.1 GiB free", "pctl gc --apply"))
        self.assertEqual(len(self.events("doctor.resolved")), 1)
        title, text, prio = notify.message(ev[0], "Box")
        self.assertEqual((title, text, prio), ("Box: Needs attention: Disk is almost full",
                                               "93% used, 2.1 GiB free Next: pctl gc --apply", "high"))
        self.assertEqual(notify.message({"event": "doctor.finding", "severity": "critical", "title": "x"})[2], "urgent")

    def test_what_is_less_serious_now_is_not_told_as_gone(self):
        """After the update that calls it medium the owner read "no longer found by the doctor" of a thing that the doctor still names."""
        t0 = 1_800_000_000
        f = lambda sev: {"severity": sev, "title": "IPv6 address without a default route", "observations": ["x"]}
        pctl.alert_findings(self.ctx, [f("high")], at=t0)
        self.assertEqual(pctl.alert_findings(self.ctx, [f("medium")], at=t0 + 3600)["resolved"], ["IPv6 address without a default route"])
        said = self.events("doctor.resolved")
        self.assertEqual([notify.message(e)[1] for e in said], ["still there, no longer serious (medium): pctl doctor"])
        self.assertEqual(pctl.alert_findings(self.ctx, [f("high")], at=t0 + 7200)["sent"], ["IPv6 address without a default route"])
        pctl.alert_findings(self.ctx, [], at=t0 + 10800)
        self.assertEqual(notify.message(self.events("doctor.resolved")[-1])[1], "no longer found by the doctor")

    def test_a_growing_number_in_the_title_is_the_same_finding(self):
        t0 = 1_800_000_000
        f = lambda h, sev="high": {"severity": sev, "title": f"Last backup is {h} h old", "observations": ["x"]}
        self.assertEqual(pctl.alert_findings(self.ctx, [f(31)], at=t0)["sent"], ["Last backup is 31 h old"])
        r = pctl.alert_findings(self.ctx, [f(32)], at=t0 + 3600)
        self.assertEqual((r["sent"], r["resolved"]), ([], []))
        # getting worse is told at once, not a day later
        self.assertEqual(pctl.alert_findings(self.ctx, [f(33, "critical")], at=t0 + 7200)["sent"],
                         ["Last backup is 33 h old"])

    def test_a_transient_finding_must_last_two_runs(self):
        t0 = 1_800_000_000
        mem = {"severity": "high", "title": "Host memory is nearly exhausted", "observations": ["x"], "transient": True}
        r = pctl.alert_findings(self.ctx, [mem], at=t0)
        self.assertEqual((r["sent"], r["open"]), ([], []))
        r = pctl.alert_findings(self.ctx, [], at=t0 + 3600)                     # a build ended: never told
        self.assertEqual((r["sent"], r["resolved"]), ([], []))
        pctl.alert_findings(self.ctx, [mem], at=t0 + 7200)
        self.assertEqual(pctl.alert_findings(self.ctx, [mem], at=t0 + 10800)["sent"], ["Host memory is nearly exhausted"])
        self.assertEqual(pctl.alert_findings(self.ctx, [], at=t0 + 14400)["resolved"], ["Host memory is nearly exhausted"])
        self.assertEqual(len(self.events("doctor.finding")), 1)

    def test_host_pressure_thresholds(self):
        import intel
        G = 1024 ** 3
        p = lambda **h: [(f["severity"], f["title"]) for f in intel.host_pressure(h)]
        self.assertEqual(p(disk_free=40 * G, disk_total=80 * G, mem_available=3 * G, mem_total=8 * G), [])
        self.assertEqual(p(disk_free=5 * G, disk_total=80 * G), [("high", "Disk is almost full")])        # 6%
        self.assertEqual(p(disk_free=2 * G, disk_total=20 * G), [("high", "Disk is almost full")])        # < 3 GiB
        self.assertEqual(p(disk_free=0.5 * G, disk_total=20 * G), [("critical", "Disk is almost full")])
        self.assertEqual(p(disk_free=20 * G, disk_total=1000 * G), [("critical", "Disk is almost full")])  # 2%
        self.assertEqual(p(mem_available=300 * 1024 ** 2, mem_total=8 * G), [("high", "Host memory is nearly exhausted")])
        self.assertEqual(p(mem_available=100 * 1024 ** 2, mem_total=8 * G), [("critical", "Host memory is nearly exhausted")])
        self.assertEqual(p(disk_free=None, disk_total=None), [])
        st = {"proxy": True, "apps": [], "host": {"disk_free": 0.5 * G, "disk_total": 20 * G}}
        titles = [f["title"] for f in intel.doctor(st, {}, {}, {}, {}, [], 1.0)]
        self.assertIn("Disk is almost full", titles)



class Receiver(http.server.BaseHTTPRequestHandler):
    got = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        Receiver.got.append((self.path, dict(self.headers), body.decode()))
        self.send_response(200); self.end_headers()

    def log_message(self, *a):
        pass


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        self.conf = Path(t) / "platform.toml"
        self.conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nmemory_budget = "1g"\n'
                             f'domain = "poc.test"\ninstance_name = "Test Box"\n')
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        Receiver.got = []
        self.proxy = {k: os.environ.get(k) for k in ("no_proxy", "NO_PROXY")}
        os.environ["no_proxy"] = os.environ["NO_PROXY"] = "127.0.0.1,localhost"      # events in this process too

    def tearDown(self):
        for k, v in self.proxy.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.srv.shutdown(); self.srv.server_close()
        self.tmp.cleanup()

    def pctl(self, *a):
        # root itself, not "sudo by someone": under sudo, pctl takes the role of SUDO_USER (CI runs the suite that way)
        env = {k: v for k, v in os.environ.items() if not k.startswith("SUDO_")}
        env.update({"PAAS_CONF": str(self.conf), "PAAS_DOCKER_DAEMON_JSON": str(Path(self.tmp.name) / "none.json"),
                    "no_proxy": "127.0.0.1,localhost", "NO_PROXY": "127.0.0.1,localhost"})
        return subprocess.run([sys.executable, str(ROOT / "pctl" / "pctl.py"), *a], env=env, capture_output=True, text=True)

    def test_an_event_goes_out_when_the_log_takes_nothing_more(self):
        """R14-73: a full or read-only disk ended the event at its line in the log, and its own alert was never sent."""
        with self.conf.open("a") as f:
            f.write(f'notify_url = "http://127.0.0.1:{self.srv.server_address[1]}/t"\nnotify_format = "ntfy"\n')
        ctx = pctl.Ctx(self.conf)
        (ctx.state / "events.jsonl").mkdir(parents=True)                 # nothing can be appended to it
        with self.assertRaises(OSError):
            ctx.event("deploy.failed", app="shop", env="production", reason="no space left")
        self.assertEqual([h["Title"] for _, h, _ in Receiver.got], ["Test Box: Deploy failed"])

    @asroot.needed("changing notifications is an admin's")
    def test_set_test_and_off(self):
        url = f"http://127.0.0.1:{self.srv.server_address[1]}/my-private-topic"
        r = self.pctl("notify", "--set", url, "--format", "ntfy")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Notifications: on", r.stdout)
        self.assertNotIn("my-private-topic", r.stdout + r.stderr)
        r = self.pctl("notify", "--test")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        path, headers, body = Receiver.got[-1]
        self.assertEqual((path, headers["Title"], body), ("/my-private-topic", "Test Box: Test notification",
                                                          "Notifications from this server reach you."))
        # an event the owner wants goes out as it is recorded
        ctx = pctl.Ctx(self.conf)
        ctx.event("deploy.failed", app="shop", env="production", reason="health check failed")
        ctx.event("deploy.succeeded", app="shop", env="production")              # not one of them
        self.assertEqual([g[2] for g in Receiver.got[1:]], ["shop/production - health check failed"])
        r = self.pctl("notify", "--off")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Notifications: off", r.stdout)
        self.assertIn('notify_url = ""', self.conf.read_text())
        self.assertIn('instance_name = "Test Box"', self.conf.read_text())

    @unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"), "age required")
    def test_an_address_connected_in_bridge(self):
        import integrations as ig
        t = Path(self.tmp.name)
        keys = t / "keys"; keys.mkdir()
        subprocess.run(["age-keygen", "-o", str(keys / "host.agekey")], capture_output=True, check=True)
        rec = [l.split(": ")[1] for l in (keys / "host.agekey").read_text().splitlines() if l.startswith("# public key")][0]
        (keys / "host.recipient").write_text(rec + "\n")
        self.conf.write_text(self.conf.read_text() + f'age_identity = "{keys}/host.agekey"\n')
        saved, ig.SECRET_DIR = ig.SECRET_DIR, t / "secrets"
        try:
            ctx = pctl.Ctx(self.conf)
            base = f"http://127.0.0.1:{self.srv.server_address[1]}"
            bad = ig.connect(pctl, ctx, "notify", {"url": "http://example.com/topic"}, "owner")   # plain http elsewhere
            self.assertEqual((bad["saved"], bad["status"]), (False, "invalid"))
            res = ig.connect(pctl, ctx, "notify", {"url": f"{base}/bridge-topic", "format": "ntfy"}, "owner")
            self.assertTrue(res["saved"], res)
            self.assertEqual(Receiver.got[-1][1]["Title"], "Test notification")          # saving sends a test
            self.assertNotIn("bridge-topic", json.dumps(ig.overview(ctx)))                 # the address is a secret
            self.assertTrue(next(f for f in ig.overview(ctx)["features"] if f["id"] == "alerts")["ready"])
            ctx = pctl.Ctx(self.conf)
            self.assertEqual(ctx.notify_conf()["notify_source"], "Bridge")
            ctx.event("backup.failed", error="disk full")
            self.assertEqual((Receiver.got[-1][0], Receiver.got[-1][2]), ("/bridge-topic", "disk full"))
            # the server's own setting takes precedence
            self.conf.write_text(self.conf.read_text() + f'notify_url = "{base}/cli-topic"\n')
            ctx = pctl.Ctx(self.conf)
            ctx.event("backup.failed", error="again")
            self.assertEqual(Receiver.got[-1][0], "/cli-topic")
            self.assertEqual(notify.status(ctx.notify_conf())["source"], "platform.toml")
        finally:
            ig.SECRET_DIR = saved

    def test_a_failing_address_is_reported_and_never_breaks_the_event(self):
        self.conf.write_text(self.conf.read_text() + 'notify_url = "http://127.0.0.1:9/x"\n')
        ctx = pctl.Ctx(self.conf)
        ctx.event("backup.failed", error="disk full")                            # must not raise
        self.assertIn("backup.failed", (ctx.state / "events.jsonl").read_text())


if __name__ == "__main__":
    unittest.main()
