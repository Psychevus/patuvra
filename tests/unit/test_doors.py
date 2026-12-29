"""The Cloudflare Tunnel's connector and direct HTTPS: when one of them carries nothing, the owner hears of it.

Seen on an installed server: with a connector that could not start (systemd tried again every five seconds) and with one that
ran without a connection to Cloudflare, no public address was answered; the doctor had no finding and nobody was told."""
import http.server
import json
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import doctor  # noqa: E402
import doors  # noqa: E402
import intel  # noqa: E402
import notify  # noqa: E402
import pctl  # noqa: E402

DNS = "Could not lookup srv records on _v2-origintunneld._tcp.argotunnel.com: lookup _v2-origintunneld._tcp.argotunnel.com on 127.0.0.11:53: no such host"
DIAL = '2026-12-23T09:00:19Z ERR Failed to dial a quic connection error="failed to dial to edge with quic: timeout" connIndex=0'


class Doors(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t, self.events, self.ready, self.journal, self.fence = 1_800_000_000.0, [], 4, "", None
        self.units = {"paas-tunnel.service": ["enabled", "active", 0], "paas-ingress.service": ["disabled", "inactive", 0]}
        self.ctx = types.SimpleNamespace(state=Path(t.name), p={}, event=lambda kind, **kw: self.events.append((kind, kw)))
        self.token = Path(t.name) / "token"
        for where, name, fake in ((pctl, "TUNNEL_TOKEN", self.token), (pctl, "run", self.run_), (pctl, "now", lambda: self.t), (pctl, "fenced_now", lambda ctx: self.fence),
                                  (doors, "connections", lambda: self.ready)):
            m = mock.patch.object(where, name, fake)
            m.start()
            self.addCleanup(m.stop)

    def run_(self, cmd, **kw):
        if cmd[:2] == ["systemctl", "show"]:
            out = "\n\n".join(f"Id={u}\nUnitFileState={e}\nActiveState={a}\nSubState={'running' if a == 'active' else 'auto-restart'}\nNRestarts={n}"
                              for u, (e, a, n) in self.units.items()) + "\n"
        else:
            self.assertEqual(cmd[0], "journalctl")
            lines, n = self.journal.splitlines(), int(cmd[cmd.index("-n") + 1])         # as systemd 252 has it
            out = "\n".join(lines[::-1][:n] if "-r" in cmd else lines[:n] if "--since" in cmd else lines[-n:])
        return types.SimpleNamespace(returncode=0, stdout=out, stderr="")

    def look(self, times=1):
        out = []
        for _ in range(times):
            out = doors.watch(pctl, self.ctx)
            self.t += 60
        return out

    def told(self):
        out, self.events = self.events, []
        return out

    def test_the_cause_is_the_newest_error_not_the_first(self):
        """Gate, Debian 12: a connector that was started again and again had said more than 60 lines, and the doctor named the first."""
        self.journal = "\n".join([f"2026-12-23T16:01:{i:02d}Z ERR something old {i}" for i in range(60)] * 2 + ["Provided Tunnel token is not valid.",
                                                                                                         "2026-12-23T16:02:30Z INF bye"])
        self.assertEqual(doors.last_words(pctl, "tunnel"), "Provided Tunnel token is not valid.")

    def test_no_program_asks_for_the_newest_lines_since_a_time_without_r(self):
        """`journalctl -n N --since T` is the first N lines on systemd 252, and the last N on 255."""
        import ast
        for f in sorted((ROOT / "pctl").glob("*.py")):
            for node in ast.walk(ast.parse(f.read_text())):
                words = [x.value for x in node.elts if isinstance(x, ast.Constant)] if isinstance(node, ast.List) else []
                if "journalctl" in words and "-n" in words and any(str(w).startswith("--since") for w in words):
                    self.assertIn("-r", words, f"{f.name}:{node.lineno}")

    def test_one_that_works_is_nobodys_news(self):
        self.assertEqual((self.look(5), self.told(), doors.findings(pctl, self.ctx)), ([], [], []))

    def test_a_connector_that_cannot_start_is_told_after_three_looks_and_found_by_the_doctor(self):
        self.units["paas-tunnel.service"][1:] = ["activating", 7]
        self.journal = f"2026-12-23T08:59:48Z INF Tunnel server stopped\n{DNS}\n"
        self.look(2)
        self.assertEqual((self.told(), doors.findings(pctl, self.ctx)), ([], []))            # a restart is not an outage
        self.assertEqual(self.look(), ["the Cloudflare Tunnel: it does not stay up: systemd starts it again and again"])
        (kind, rec), = self.told()
        self.assertEqual((kind, rec["service"]), ("door.closed", "the Cloudflare Tunnel"))
        self.assertIn("again and again: Could not lookup srv records", rec["error"])
        self.look(30)
        self.assertEqual(self.told(), [])                                                      # once
        self.t += 6 * 3600
        self.look()
        self.assertEqual([k for k, _ in self.told()], ["door.closed"])                         # and every six hours
        f, = doors.findings(pctl, self.ctx)
        self.assertEqual((f["severity"], f["title"]), ("critical", "The Cloudflare Tunnel does not work: the public addresses are down"))
        self.assertEqual(f["hypotheses"][0]["text"], "This server cannot resolve names")
        self.assertTrue(any("no such host" in x for x in f["observations"]))

    def test_one_that_runs_without_a_connection_is_shut_too(self):
        # systemd calls it "active", and so did every page of Bridge
        self.ready, self.journal = 0, f"{DIAL}\n2026-12-23T09:00:24Z INF Tunnel connection curve preferences: [CurveP256] connIndex=0\n"
        self.look(3)
        (_, rec), = self.told()
        self.assertTrue(rec["error"].startswith("it runs, and has no connection to Cloudflare: Failed to dial a quic connection"), rec)
        self.assertEqual(doors.tunnel(pctl)[0], False)
        self.assertIn("runs, without a connection to Cloudflare: Failed to dial", doors.tunnel(pctl)[1])
        self.assertIn("port 7844", doors.findings(pctl, self.ctx)[0]["hypotheses"][0]["text"])

    def test_one_that_runs_for_a_moment_between_two_deaths_does_not_work(self):
        self.ready = None
        self.look()
        for n in (3, 6, 9):
            self.units["paas-tunnel.service"][2] = n
            self.look()
        self.assertEqual([k for k, _ in self.told()], ["door.closed"])
        self.units["paas-tunnel.service"][2] = 0                      # `systemctl restart` starts the count again
        self.look()
        self.assertEqual([k for k, _ in self.told()], ["door.open"])
        self.look(5)
        self.assertEqual((self.told(), doors.findings(pctl, self.ctx)), ([], []))

    def test_a_short_outage_is_not_told_and_not_taken_back(self):
        self.ready = 0
        self.look(2)
        self.ready = 4
        self.look(2)
        self.ready = 0
        self.look(2)
        self.assertEqual(self.told(), [])

    def test_a_refused_token_leads_to_a_new_one(self):
        self.units["paas-tunnel.service"][1:] = ["activating", 7]
        self.journal = "Provided Tunnel token is not valid.\nSee 'cloudflared tunnel run --help'.\n"
        self.look(3)
        f, = doors.findings(pctl, self.ctx)
        self.assertIn("it says: Provided Tunnel token is not valid.", f["observations"])
        self.assertIn("pctl domain apply", [a["command"] for a in f["actions"]])

    def test_direct_https_that_cannot_open_its_port(self):
        self.units = {"paas-tunnel.service": ["disabled", "inactive", 0], "paas-ingress.service": ["enabled", "activating", 40]}
        self.journal = '{"level":"info","msg":"x"}\nError: loading initial config: listening on :443: listen tcp :443: bind: address already in use\n'
        self.look(3)
        self.assertEqual(self.told()[0][1]["service"], "direct HTTPS")
        f, = doors.findings(pctl, self.ctx)
        self.assertEqual((f["title"], f["hypotheses"][0]["text"]), ("Direct HTTPS does not work: the public addresses are down",
                                                                    "Another program holds port 80 or 443, or its settings are damaged"))

    def test_a_door_nobody_opened_or_somebody_closed_on_purpose_is_not_watched(self):
        for state in ("disabled", "", "masked"):
            self.units["paas-tunnel.service"] = [state, "inactive", 0]
            self.look(4)
        self.assertEqual((self.told(), doors.findings(pctl, self.ctx)), ([], []))

    def test_one_that_was_switched_off_while_it_was_down_leaves_no_finding(self):
        self.ready = 0
        self.look(4)
        self.assertEqual(len(doors.findings(pctl, self.ctx)), 1)
        self.units["paas-tunnel.service"] = ["disabled", "inactive", 0]
        self.look()
        self.assertEqual(doors.findings(pctl, self.ctx), [])

    def test_one_with_its_settings_here_that_is_off_is_found(self):
        """After `host/uninstall.sh` and a new installation every app ran, no visitor reached one, and the doctor was content."""
        self.units["paas-tunnel.service"] = ["disabled", "inactive", 0]
        self.ctx.p = {"direct_https": True}
        self.look(2)
        self.assertEqual(doors.findings(pctl, self.ctx), [])             # an installation takes a minute
        self.look()
        f, = doors.findings(pctl, self.ctx)
        self.assertEqual((f["severity"], f["title"], [a["command"] for a in f["actions"]]),
                         ("high", "Direct HTTPS is set up here and switched off", ["pctl ingress --apply", "pctl ingress --off"]))
        self.assertIn("no visitor from the internet reaches an app through this server", f["observations"])
        self.assertEqual(self.told(), [], "a finding of this weight is sent by itself")
        self.token.write_text("t")
        self.look(3)
        self.assertEqual([f["title"].split(" is ")[0] for f in doors.findings(pctl, self.ctx)], ["The Cloudflare Tunnel", "Direct HTTPS"])
        self.units["paas-ingress.service"] = ["enabled", "active", 0]
        self.look()
        f, = doors.findings(pctl, self.ctx)                               # moved from one to the other: it may be meant so
        self.assertEqual((f["severity"], f["observations"][1]), ("low", "direct HTTPS is open"))
        self.assertEqual(f["actions"][0]["command"], "systemctl enable --now paas-tunnel.service")
        self.units["paas-tunnel.service"] = ["enabled", "active", 0]
        self.look()
        self.assertEqual((doors.findings(pctl, self.ctx), self.told()), ([], []))

    def test_one_that_was_off_and_cannot_start_is_counted_from_its_start(self):
        self.token.write_text("t")
        self.units["paas-tunnel.service"] = ["disabled", "inactive", 0]
        self.look(5)
        self.units["paas-tunnel.service"] = ["enabled", "activating", 3]
        self.look(2)
        self.assertEqual((self.told(), doors.findings(pctl, self.ctx)), ([], []))
        self.look()
        self.assertEqual([k for k, _ in self.told()], ["door.closed"])

    def test_a_fenced_primary_serves_nobody_on_purpose(self):
        self.ready, self.fence = 0, {"why": "the standby took over"}
        self.look(4)
        self.assertEqual(self.told(), [])

    def test_a_damaged_record_is_begun_again(self):
        (self.ctx.state / doors.STATE).write_text('{"tunnel": 7}')
        self.ready = 0
        self.look(3)
        self.assertEqual([k for k, _ in self.told()], ["door.closed"])

    def test_it_reaches_the_owner_and_the_story(self):
        self.assertTrue(notify.wanted("door.closed") and notify.wanted("door.open"))
        title, text, prio = notify.message({"event": "door.closed", "service": "the Cloudflare Tunnel", "error": "it runs", "then": "look"})
        self.assertEqual((title, text, prio), ("The public addresses of this server are down", "the Cloudflare Tunnel - it runs - look", "urgent"))
        ev = [{"ts": pctl.iso(), "event": "door.closed", "service": "the Cloudflare Tunnel", "error": "it runs"},
              {"ts": pctl.iso(), "event": "door.open", "service": "the Cloudflare Tunnel"}]
        self.assertEqual({s["title"] for s in intel.stories(ev)}, {"The public addresses of this server are down", "The public addresses are back"})

    def test_the_doctor_puts_it_first_and_the_watchdog_looks_without_docker(self):
        import cmd_apps
        self.ready = 0
        with mock.patch.object(doctor, "docker_watch", lambda p, ctx: "no answer"), \
                mock.patch.object(cmd_apps, "pctl", pctl):
            for _ in range(3):
                with self.assertRaisesRegex(pctl.PctlError, "Docker does not answer"):
                    cmd_apps.cmd_watchdog(self.ctx, None, None, "admin", "root")
        self.assertEqual([k for k, _ in self.told()], ["door.closed"])


class Ready(unittest.TestCase):
    """cloudflared's own answer, as the pinned version gives it: 200 with connections, 503 without, and nothing at all."""

    def ask(self, code, body):
        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def do_GET(self):
                raw = body.encode()
                self.send_response(code); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        with srv, mock.patch.object(doors, "READY", f"http://127.0.0.1:{srv.server_address[1]}/ready"), \
                mock.patch.dict("os.environ", {"http_proxy": "http://127.0.0.1:1"}):
            try:
                return doors.connections()
            finally:
                srv.shutdown()

    def test_it(self):
        self.assertEqual(self.ask(200, json.dumps({"status": 200, "readyConnections": 4})), 4)
        self.assertEqual(self.ask(503, json.dumps({"status": 503, "readyConnections": 0})), 0)
        for odd in ("", "[]", '{"readyConnections": null}'):
            self.assertIsNone(self.ask(200, odd))
        with mock.patch.object(doors, "READY", "http://127.0.0.1:9/ready"):
            self.assertIsNone(doors.connections())


if __name__ == "__main__":
    unittest.main()
