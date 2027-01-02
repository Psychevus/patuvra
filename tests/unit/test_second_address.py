"""A second address for notifications, and a message that was taken without an answer (pctl/notify.py, pctl/unsent.py): each
address gets once what it did not take, a repetition can be told from a new message, and nobody is sent the same one all night.
Run: python3 -m unittest discover -s tests/unit -v"""
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import asroot  # noqa: E402
import loopport  # noqa: E402
import notify
import pctl
import unsent


class Address:
    """A receiver of its own port: `code` it answers with, after `wait` seconds; `got` is what it took."""

    def __init__(self, case, code=200, wait=0.0):
        self.code, self.wait, self.got, self.asked = code, wait, [], 0
        me = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
                me.asked += 1
                if me.code < 400:
                    me.got.append((self.headers, body))
                time.sleep(me.wait)
                try:
                    self.send_response(me.code)
                    if me.code == 302:
                        self.send_header("Location", "/sign-in")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                except OSError:                        # whoever asked has hung up
                    pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass

        class Server(http.server.ThreadingHTTPServer):
            def handle_error(self, *a):
                pass
        srv = Server(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        case.addCleanup(srv.server_close)
        case.addCleanup(srv.shutdown)
        self.url = f"http://127.0.0.1:{srv.server_address[1]}/secret-topic"

    def texts(self):
        return [b for _, b in self.got]


class Base(unittest.TestCase):
    FORMAT = "ntfy"

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = Path(t.name)
        self.conf = self.dir / "platform.toml"
        self.first, self.second = Address(self), Address(self)
        env = mock.patch.dict(os.environ, {"no_proxy": "127.0.0.1", "NO_PROXY": "127.0.0.1"})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("PAAS_SANDBOXED", None)
        self.load()

    def load(self, second=True, **more):
        keys = {"notify_url": self.first.url, "notify_format": self.FORMAT, "alive_url": "https://hc.example/x",
                **({"notify_second_url": self.second.url, "notify_second_format": self.FORMAT} if second else {}), **more}
        self.conf.write_text(f'[platform]\nstate_dir = "{self.dir}/state"\nrun_dir = "{self.dir}/run"\nmemory_budget = "1g"\ndomain = "poc.test"\n'
                             + "".join(f"{k} = {json.dumps(v)}\n" for k, v in keys.items()))
        self.ctx = pctl.Ctx(self.conf)
        self.ctx.state.mkdir(parents=True, exist_ok=True)

    def fails(self, app="shop"):
        self.ctx.event("deploy.failed", app=app, env="production", reason="health check failed")

    def again(self, **kw):
        return unsent.again(self.ctx, "Box", pctl.redact, pctl.log, **kw)


@asroot.needed("what waits is written by root alone")
class Second(Base):
    def test_the_first_is_down_and_the_second_has_the_message_at_once(self):
        self.first.code = 503
        self.fails()
        self.assertEqual(len(self.second.got), 1)
        text = self.second.texts()[0]
        self.assertTrue(text.startswith("shop/production - health check failed"), text)
        self.assertIn("sent here because http://127.0.0.1", text)           # that the first is away is news too
        self.assertNotIn("secret-topic", text)
        self.first.code = 200
        self.assertEqual(self.again(force=True), 1)                         # and the first has it when it is back: once
        self.assertEqual((len(self.first.got), len(self.second.got)), (1, 1))
        self.assertEqual(self.again(force=True), 0)
        self.assertEqual((len(self.first.got), len(self.second.got)), (1, 1))

    def test_nobody_is_there_at_all(self):
        """Not an answer that says no: no answer to the call itself."""
        self.load(notify_url=f"http://127.0.0.1:{loopport.kept(self.addCleanup)}/x")
        self.fails()
        self.assertEqual(len(self.second.got), 1)
        self.assertEqual(unsent.waiting(self.ctx)["count"], 1)

    def test_while_the_first_answers_the_second_hears_nothing(self):
        self.fails()
        self.assertEqual((len(self.first.got), self.second.asked), (1, 0))
        self.assertEqual([x.name for x in self.ctx.state.glob("notify-*")], [])

    def test_both_down_both_have_it_once(self):
        self.first.code = self.second.code = 502
        self.fails("a")
        self.fails("b")
        self.assertEqual([unsent.waiting(self.ctx, n)["count"] for n in (0, 1)], [2, 2])
        self.second.code = 200
        self.assertEqual(self.again(force=True), 2)
        self.assertEqual((len(self.first.got), len(self.second.got)), (0, 2))
        self.assertIsNone(unsent.waiting(self.ctx, 1))                       # each has a queue of its own
        self.first.code = 200
        self.assertEqual(self.again(force=True), 2)
        for _ in range(3):
            self.assertEqual(self.again(force=True), 0)
        self.assertEqual([sorted(t.split(") ")[1].split("/")[0] for t in x.texts()) for x in (self.first, self.second)], [["a", "b"], ["a", "b"]])
        self.assertEqual([x.name for x in self.ctx.state.glob("notify-*") if x.name != unsent.LOCK], [])

    def test_a_second_address_that_is_switched_off_leaves_nothing_behind(self):
        self.first.code = self.second.code = 502
        self.fails()
        self.load(second=False)
        self.again(force=True)
        self.assertEqual(sorted(x.name for x in self.ctx.state.glob("notify-*") if x.name != unsent.LOCK), ["notify-unsent.jsonl", "notify-way.json"])

    def test_nobody_complains_of_an_address_that_was_taken_away(self):
        (self.ctx.state / "notify-way-2.json").write_text(json.dumps({"since": "t0", "t": 1, "tries": 9, "error": "gone"}))
        self.assertEqual(len(unsent.findings(pctl, self.ctx)), 1)
        self.load(second=False)
        self.assertEqual(unsent.findings(pctl, self.ctx), [])

    def test_the_doctor_tells_one_from_both_and_tells_it_through_the_other(self):
        self.first.code = 404
        self.fails()
        self.again(force=True)
        with mock.patch.object(pctl, "now", return_value=time.time() + 700):
            f, = [x for x in unsent.findings(pctl, self.ctx) if x["severity"] == "high"]
            self.assertIn("the first", f["title"])
            self.assertNotIn("secret-topic", json.dumps(f))
            self.assertEqual(pctl.alert_findings(self.ctx, [f])["sent"], [f["title"]])      # the other one takes it
            self.assertIn("takes nothing: the first", self.second.got[-1][0]["Title"])
            self.second.code = 404
            self.fails()
            self.again(force=True)
        with mock.patch.object(pctl, "now", return_value=time.time() + 1400):
            f, = [x for x in unsent.findings(pctl, self.ctx) if x["severity"] == "high"]
            self.assertEqual(f["title"], "Notifications do not reach you")
            self.assertEqual(pctl.alert_findings(self.ctx, [f])["sent"], [])                # nobody would hear it


class OneFate(Base):
    def found(self, here=()):
        with mock.patch.object(pctl, "routes_from_state", return_value={"ntfy/production": {"hosts": list(here)}}):
            return [(f["severity"], f["title"]) for f in unsent.findings(pctl, self.ctx)]

    def test_addresses_that_go_away_together(self):
        for first, second, alive, want in (
                ("https://ntfy.sh/aaaaaaaa", "https://hooks.slack.com/services/x", "", []),
                ("https://ntfy.sh/aaaaaaaa", "https://ntfy.sh/bbbbbbbb", "", [("low", "Both notification addresses are on one machine")]),
                ("https://alerts.box.example/a", "https://NTFY.box.example/b", "", [("medium", "Nobody hears of it when this server is down")]),
                ("https://alerts.box.example/a", None, "", [("low", "Nobody hears of it when this server is down")]),
                ("https://alerts.box.example/a", None, "https://hc.example/x", []),                     # somebody elsewhere notices the silence
                ("https://alerts.box.example/a", "https://ntfy.sh/bbbbbbbb", "", []),
                ("http://127.0.0.1:81/x", "http://localhost:82/x", "", [("medium", "Nobody hears of it when this server is down")]),
                ("https://ntfy.sh/aaaaaaaa", None, "", [])):
            with self.subTest(first=first, second=second, alive=alive):
                self.load(second=False, notify_url=first, alive_url=alive, **({"notify_second_url": second} if second else {}))
                self.assertEqual(self.found(["alerts.box.example", "ntfy.box.example"]), want)

    def test_routes_that_cannot_be_read_are_no_accusation(self):
        self.load(second=False, notify_url="https://alerts.box.example/a", alive_url="")
        with mock.patch.object(pctl, "routes_from_state", side_effect=OSError("disk")):
            self.assertEqual(unsent.findings(pctl, self.ctx), [])


@asroot.needed("what waits is written by root alone")
class TakenWithoutAnAnswer(Base):
    """A relay that sends a mail and answers after the time was up: the mail is there. Up to 0.27 it was sent again a minute
    later, and with a relay that was always slow every minute."""

    def setUp(self):
        super().setUp()
        for name, s in (("PATIENCE", 1), ("UNHURRIED_S", 0.3)):       # half a second is long here
            p = mock.patch.object(notify, name, s, create=True)
            p.start()
            self.addCleanup(p.stop)
        send = notify.send                                # the limit of an event is the function's own: a shorter one for the test
        p = mock.patch.object(notify, "send", lambda c, r, i, red=str, timeout=0.15: send(c, r, i, red, timeout))
        p.start()
        self.addCleanup(p.stop)

    def test_it_is_not_sent_again_every_minute(self):
        self.first.wait = 0.6
        self.fails()
        now, sent = time.time(), []
        for minute in range(1, 60 * 72):
            with mock.patch.object(self.first, "wait", 0.45):
                before = self.first.asked
                self.again(at=now + 60 * minute)
            if self.first.asked > before:
                sent.append(minute)
        self.assertEqual(self.first.asked, 1 + len(unsent.APART))
        self.assertGreater(sent[1] - sent[0], 8)
        self.assertGreater(sent[-1] - sent[-2], 23 * 60)
        up = [json.loads(x) for x in (self.ctx.state / "events.jsonl").read_text().splitlines()]
        self.assertEqual([(e["count"], e["times"]) for e in up if e["event"] == "notify.given_up"], [(1, 6)])
        self.assertEqual(unsent._lines(self.ctx), [])

    def test_a_repetition_says_so_and_carries_the_same_id(self):
        self.first.wait = 0.4
        self.fails()
        self.first.wait = 0
        self.assertEqual(self.again(force=True), 1)
        (h1, t1), (h2, t2) = self.first.got
        self.assertEqual(h1["Idempotency-Key"], h2["Idempotency-Key"])
        self.assertEqual(h1["X-Sequence-ID"], h2["X-Sequence-ID"])          # ntfy replaces the message on the phone
        self.assertRegex(h1["X-Sequence-ID"], r"^[-_A-Za-z0-9]{1,64}$")     # what ntfy takes as one
        self.assertNotIn("you may have it already", t1)
        self.assertIn("sent before without an answer: you may have it already", t2)
        self.fails()
        self.assertNotEqual(self.first.got[-1][0]["Idempotency-Key"], h1["Idempotency-Key"])       # another event is another message

    def test_an_address_that_takes_its_time_is_given_it(self):
        self.first.wait = 0.4
        rec = {"ts": pctl.iso(), "event": "deploy.failed", "app": "x"}
        with mock.patch.object(notify, "PATIENCE", 10):
            self.assertEqual(notify.send(self.ctx.notify_conf(), rec, None, timeout=0.2), 200)
        with self.assertRaisesRegex(TimeoutError, "took the message and did not answer within 0.2 seconds"):
            notify.send(self.ctx.notify_conf(), rec, None, timeout=0.2)

    def test_what_was_not_handed_over_is_asked_for_again_as_before(self):
        """Refused by the address: nobody has it, so no repetition is feared."""
        self.first.code = 503
        self.fails()
        now = time.time()
        for minute in range(1, 6):
            self.again(at=now + 60 * minute)
        self.assertEqual(self.first.asked, 6)
        self.first.code = 200
        self.again(at=now + 60 * 7)
        self.assertIn("delivered late", self.first.texts()[-1])

    def test_a_gateway_that_waited_in_vain_knows_no_more(self):
        self.first.code = 524
        self.fails()
        now = time.time()
        for minute in range(1, 6):
            self.again(at=now + 60 * minute)
        self.assertEqual(self.first.asked, 2)

    def test_one_that_waits_does_not_hold_the_new_ones(self):
        self.first.wait = 0.4
        self.fails("old")
        self.again(at=time.time() + 60)
        self.first.wait = 0
        self.first.code = 503
        self.fails("new")
        self.first.code = 200
        self.assertEqual(self.again(at=time.time() + 180), 1)                # "old" has its own time
        self.assertIn("new/", self.first.texts()[-1])
        self.assertEqual(len(unsent._lines(self.ctx)), 1)

    def test_a_pass_has_an_end(self):
        """The watchdog sends them, and it has apps to look after."""
        self.first.code = 503
        for i in range(3):
            self.fails(f"app{i}")
        self.first.code, self.first.wait = 200, 0.2
        with mock.patch.object(unsent, "PASS_S", 0.1):
            self.assertEqual(self.again(force=True), 1)
        self.assertEqual(len(unsent._lines(self.ctx)), 2)

    def test_a_damaged_count_is_none(self):
        for what in ("x", [1], [None, None], {"a": 1}, [-4, 5]):
            self.assertEqual(unsent._handed({"_handed": what})[0], 0, what)
        self.assertTrue(unsent._due({"_handed": "x"}, time.time()))


class TheMessageItself(Base):
    FORMAT = "json"

    def test_it_names_itself_in_every_format(self):
        """Python's own name is refused by the browser check many addresses have in front (Cloudflare: 403, error 1010)."""
        rec = {"ts": "2026-12-30T12:00:00Z", "event": "deploy.failed", "app": "shop"}
        for fmt in notify.FORMATS:
            r = notify.request("https://a.example/x", fmt, rec, None)
            self.assertEqual(r.get_header("User-agent"), "paas-notify", fmt)
            self.assertRegex(r.get_header("Idempotency-key"), "^[0-9a-f]{32}$", fmt)
            self.assertEqual(notify.request("https://a.example/x", fmt, {**rec, "id": "k1"}, None).get_header("Idempotency-key"), "k1", fmt)
        self.fails()
        self.assertEqual(self.first.got[0][0]["User-Agent"], "paas-notify")

    def test_the_json_is_the_event_as_before_and_its_id(self):
        self.fails()
        head, body = self.first.got[0]
        rec = json.loads(body)
        self.assertEqual((rec["event"], rec["app"], rec["reason"], head["Title"]), ("deploy.failed", "shop", "health check failed", "paas: deploy.failed"))
        self.assertEqual(rec["id"], head["Idempotency-Key"])
        self.assertEqual([k for k in rec if k.startswith("_")], [])

    def test_a_redirect_is_not_a_delivery(self):
        """It turned the message into a question without a text, and the sign-in page it led to answered 200."""
        self.first.code = 302
        self.load(second=False)
        self.fails()
        if os.geteuid() == 0:
            self.assertIn("302", unsent.waiting(self.ctx)["error"])
        with self.assertRaisesRegex(Exception, "302"):
            notify.send(self.ctx.notify_conf(), {"ts": "x", "event": "deploy.failed"}, None)


class Settings(Base):
    def cli(self, *a):
        return subprocess.run([sys.executable, str(ROOT / "pctl" / "pctl.py"), "--json", *a], capture_output=True, text=True,
                              env={**os.environ, "PAAS_CONF": str(self.conf)}, timeout=60)

    @asroot.needed("changing notifications is an admin's")
    def test_on_the_command_line(self):
        self.load(second=False, notify_url="")
        r = self.cli("notify", "--second", self.second.url)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no first address yet", r.stdout + r.stderr)
        self.assertEqual(self.cli("notify", "--set", self.first.url).returncode, 0)
        r = self.cli("notify", "--second", self.first.url)
        self.assertIn("that is the first address", r.stdout + r.stderr)
        r = self.cli("notify", "--second", "http://elsewhere.example/x")
        self.assertIn("must be https", r.stdout + r.stderr)
        r = self.cli("notify", "--second", self.second.url, "--format", "ntfy")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("secret-topic", r.stdout + r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual((out["second"]["configured"], out["second"]["format"], out["changed"]), (True, "ntfy", ["notify_second_url", "notify_second_format"]))
        self.second.code = 500
        r = self.cli("notify", "--test")                                     # each is asked, and one that fails is a failure
        out = json.loads(r.stdout)
        self.assertEqual((r.returncode, out["ok"], out["second"]["ok"]), (1, True, False), r.stdout)
        self.assertIn("500", out["second"]["error"])
        self.second.code = 200
        self.assertEqual(self.cli("notify", "--test").returncode, 0)
        self.assertEqual([len(x.got) for x in (self.first, self.second)], [2, 1])
        self.assertEqual(json.loads(self.cli("notify", "--second", "off").stdout)["second"]["configured"], False)
        self.cli("notify", "--second", self.second.url)
        out = json.loads(self.cli("notify", "--off").stdout)
        self.assertEqual((out["configured"], out["second"]["configured"]), (False, False))

    def test_in_words(self):
        r = {**notify.status(self.ctx.notify_conf()), "waiting": None}
        r["second"]["waiting"] = {"since": "t0", "error": "HTTP Error 404: Not Found", "count": 3}
        text = notify.human(r)
        self.assertIn("when it does not take a message: to http://127.0.0.1", text)
        self.assertIn("NOT ARRIVING since t0", text)
        slow = notify.human({**r, "sent": 200, "ok": True, "seconds": 7.5})
        self.assertIn("it took 7.5 seconds to answer", slow)
        self.assertNotIn("seconds to answer", notify.human({**r, "sent": 200, "ok": True, "seconds": 0.4}))
        self.load(second=False)
        self.assertIn("no second address", notify.human(notify.status(self.ctx.notify_conf())))

    def test_connected_in_bridge(self):
        import integrations as ig
        cfg = ig.validate_fields("notify", {"url": self.first.url, "second_url": self.second.url, "second_format": "ntfy"})
        said = ig.probe_notify(cfg)
        self.assertEqual([len(x.got) for x in (self.first, self.second)], [1, 1])
        self.assertIn(", then ", said["identity"])
        self.assertNotIn("secret-topic", json.dumps(said))
        self.second.code = 403
        with self.assertRaisesRegex(ig.ProbeError, "the second address: the address answered HTTP 403"):
            ig.probe_notify(cfg)
        self.load(second=False, notify_url="")
        (self.dir / "ig").mkdir()
        (self.dir / "ig" / "notify.age").write_text("x")
        with mock.patch.object(ig, "SECRET_DIR", self.dir / "ig"), mock.patch.object(ig, "load_secret", return_value=cfg):
            conf = self.ctx.notify_conf()
        self.assertEqual((conf["notify_url"], conf["second"]["notify_url"], conf["second"]["notify_source"]), (self.first.url, self.second.url, "Bridge"))
        self.assertNotIn("secret-topic", pctl.redact(self.second.url))

    def test_a_standby_tells_whom_its_primary_tells(self):
        import standbycare
        (self.dir / "in" / "etc").mkdir(parents=True)
        (self.dir / "in" / "etc" / "platform.toml").write_text(self.conf.read_text())
        with mock.patch("standby.waiting", return_value=True):
            conf = standbycare.primarys_address(self.dir / "in")
        self.assertEqual([c["notify_url"] for _, c in notify.addresses(conf)], [self.first.url, self.second.url])


class DatabaseJobs(Base):
    """host/db-jobs sends by itself: it runs apart from the platform's code."""

    def test_a_failed_database_job_is_told_to_the_second_when_the_first_is_away(self):
        import importlib.machinery
        import importlib.util
        with mock.patch.object(sys, "dont_write_bytecode", True):
            loader = importlib.machinery.SourceFileLoader("paas_db_jobs", str(ROOT / "host" / "db-jobs" / "paas-db-jobs"))
            jobs = importlib.util.module_from_spec(importlib.util.spec_from_loader("paas_db_jobs", loader))
            loader.exec_module(jobs)
        with mock.patch.object(jobs, "PLATFORM", self.conf), mock.patch.object(jobs, "STATE", self.dir / "jobs.json"):
            daemon = jobs.Runner()
            daemon.outcome("db", "app", {"jobname": "nightly"}, False, "no such table")
            self.assertEqual((len(self.first.got), self.second.asked), (1, 0))
            self.assertEqual(self.first.got[0][0]["User-Agent"], "paas-notify")
            self.first.code = 503
            daemon.outcome("db", "app", {"jobname": "nightly"}, True, "")
        self.assertEqual(self.second.got[0][0]["Title"], "paas: db-job.recovered")


if __name__ == "__main__":
    unittest.main()
