"""The takeover harness (tools/dr/dr.py): its arithmetic, and a whole trial against a pair whose losses are known.

A real trial runs between two disposable servers (docs/dr-test.md). Here a fake pair in this process stands in: a
primary that takes writes, a standby that receives a copy of them every so often (as WAL arrives every minute), a
failure that stops the primary and the copying, and a promotion after which the standby takes writes. The fake knows
exactly which acknowledged writes the standby never received; the harness must count the same, see a primary that
keeps taking writes after the standby took over, and refuse to call a trial that measured nothing a pass.
"""
from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("dr", ROOT / "tools" / "dr" / "dr.py")
dr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dr)


class Pair:
    """Primary and standby in one server: /p/* and /s/*; /fail, /promote, /resume as the hooks' targets."""

    def __init__(self, ship_every: float = 0.4, crash: bool = True, flush: bool = False):
        self.lock = threading.Lock()
        self.primary: list[str] = []        # what the primary committed (and answered)
        self.shipped: list[str] = []        # the copy the standby has
        self.standby: list[str] = []        # the standby's own data once promoted
        self.counter_p = 0
        self.counter_s = None
        self.down = False                   # the primary does not answer
        self.cut = False                    # nothing reaches the standby any more
        self.promoted = False
        self.crash, self.flush = crash, flush
        self.ship_every = ship_every
        pair = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def answer(self, code, body=None):
                data = json.dumps(body or {}).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                return self.do_GET()

            def do_GET(self):
                u = urlsplit(self.path)
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                with pair.lock:
                    if u.path.startswith("/p/") and pair.down:
                        self.close_connection = True          # a crashed server: no answer at all
                        return
                    if u.path == "/p/write":
                        pair.primary.append(q["token"])
                        return self.answer(200, {"ok": True})
                    if u.path == "/p/counter":
                        pair.counter_p += 1
                        return self.answer(200, {"ok": True, "value": pair.counter_p})
                    if u.path in ("/s/write", "/s/counter", "/s/serve") and not pair.promoted:
                        return self.answer(503, {"ok": False, "standby": True})
                    if u.path == "/s/write":
                        pair.standby.append(q["token"])
                        return self.answer(200, {"ok": True})
                    if u.path == "/s/counter":
                        pair.counter_s += 1
                        return self.answer(200, {"ok": True, "value": pair.counter_s})
                    if u.path == "/s/serve":
                        return self.answer(200, {"ok": True})
                    if u.path == "/s/read":
                        return self.answer(200, {"tokens": pair.shipped + pair.standby})
                    if u.path == "/fail":
                        pair.down = pair.crash
                        if pair.flush:
                            pair.shipped = list(pair.primary)
                            pair.shipped_counter = list(range(1, pair.counter_p + 1))
                        pair.cut = True
                        return self.answer(200)
                    if u.path == "/promote":
                        pair.promoted = True
                        pair.counter_s = len(pair.shipped_counter)
                        return self.answer(200)
                    if u.path == "/resume":
                        pair.down = False
                        return self.answer(200)
                return self.answer(404)

        self.shipped_counter: list[int] = []
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        self.stop = threading.Event()
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        threading.Thread(target=self.ship, daemon=True).start()

    def ship(self):
        while not self.stop.wait(self.ship_every):
            with self.lock:
                if not self.cut:
                    self.shipped = list(self.primary)
                    self.shipped_counter = list(range(1, self.counter_p + 1))

    def close(self):
        self.stop.set()
        self.httpd.shutdown()
        self.httpd.server_close()

    def url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def hook(self, path: str) -> dict:
        code = f"import urllib.request; urllib.request.urlopen({self.url(path)!r}, data=b'', timeout=5).read()"
        return {"cmd": [sys.executable, "-I", "-c", code], "timeout": 10}

    def config(self, mode="token", fence="provider", resume=False, **kw) -> dict:
        w = "write?token={token}" if mode == "token" else "counter"
        c = {"name": "fake", "scenario": "crash" if self.crash else "partition", "fence": fence, "mode": mode,
             "interval": 0.03, "serve_every": 0.1, "warmup": 1.2, "promote_after": 0.2, "timeout": 10, "watch_old": 0.6,
             "primary": {"write": {"http": {"url": self.url(f"/p/{w}"), "method": "POST"}, "timeout": 1}},
             "standby": {"write": {"http": {"url": self.url(f"/s/{w}"), "method": "POST"}, "timeout": 1},
                         "read": {"http": {"url": self.url("/s/read")}, "timeout": 5},
                         "serve": {"http": {"url": self.url("/s/serve")}, "timeout": 1}},
             "hooks": {"fail": self.hook("/fail"), "promote": self.hook("/promote"),
                       "resume": self.hook("/resume") if resume else None},
             "targets": {"rpo_seconds": 60, "rto_seconds": 60}}
        c.update(kw)
        return dr.load_config(c)


class Trial(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dr-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def trial(self, pair: Pair, cfg: dict, name="t") -> dict:
        self.addCleanup(pair.close)
        dr.run(cfg, self.tmp / name)
        doc, rc = dr.judge([self.tmp / name])
        return doc["trials"][0] | {"rc": rc}

    def test_a_crash_counts_exactly_the_writes_the_standby_never_received(self):
        pair = Pair(ship_every=0.4)
        t = self.trial(pair, pair.config())
        truth = [x for x in pair.primary if x not in pair.shipped]
        self.assertGreater(len(pair.primary), 10, "the trial wrote under way")
        self.assertEqual(t["rpo_writes"], len(truth), t)
        self.assertEqual(t["holes"], 0)
        self.assertEqual(t["standby_lost"], 0)
        self.assertEqual(t["split_brain"], 0)
        self.assertEqual(t["old_after_promote"], 0)
        self.assertGreater(t["rto_write"], 0.2)                 # at least promote_after
        self.assertLessEqual(t["rto_serve"], t["rto_write"] + 1.5)
        self.assertLess(t["rpo_seconds"], 0.4 + 0.3, "at most a shipping interval and a write")
        self.assertTrue(t["verdict"]["ok"], t["verdict"])
        self.assertEqual(t["rc"], 0)

    def test_nothing_lost_when_the_last_copy_holds_everything(self):
        pair = Pair(flush=True)          # the failure stops the primary, then one last copy reaches the standby
        t = self.trial(pair, pair.config())
        self.assertEqual(pair.shipped, pair.primary)
        self.assertEqual((t["rpo_writes"], t["rpo_seconds"]), (0, 0.0), t)
        self.assertTrue(t["verdict"]["ok"])

    def test_a_primary_that_keeps_taking_writes_is_a_split_brain(self):
        pair = Pair(crash=False)        # cut off from the standby, still answering clients
        t = self.trial(pair, pair.config(fence="provider"))
        self.assertGreater(t["split_brain"], 0, t)
        self.assertGreater(t["old_after_promote"], 0)
        self.assertGreater(t["acked_after_failure"], 0)
        self.assertFalse(t["verdict"]["ok"])
        self.assertTrue(any("split brain" in f for f in t["verdict"]["fails"]), t["verdict"])
        self.assertEqual(t["rc"], 1)

    def test_without_a_fence_the_same_is_reported_as_not_exclusive(self):
        pair = Pair(crash=False)
        t = self.trial(pair, pair.config(fence="none"))
        self.assertGreater(t["split_brain"], 0)
        self.assertTrue(t["verdict"]["ok"], t["verdict"])
        self.assertTrue(any(n.startswith("not exclusive") for n in t["verdict"]["notes"]))

    def test_a_paused_primary_resumed_after_the_promotion_is_seen(self):
        pair = Pair(crash=True)
        t = self.trial(pair, pair.config(fence="lease", resume=True))
        self.assertGreater(t["old_after_promote"], 0, t)
        self.assertGreater(t["split_brain"], 0)
        self.assertFalse(t["verdict"]["ok"])

    def test_counter_mode(self):
        pair = Pair(ship_every=0.4)
        t = self.trial(pair, pair.config(mode="counter"))
        truth = pair.counter_p - len(pair.shipped_counter)
        self.assertEqual(t["rpo_writes"], truth, t)
        self.assertTrue(t["verdict"]["ok"], t["verdict"])

    def test_events_hold_both_clocks_and_the_hooks_output(self):
        pair = Pair()
        self.trial(pair, pair.config(), name="ev")
        evs = dr.read_events(self.tmp / "ev")
        kinds = {e["ev"] for e in evs}
        self.assertTrue({"start", "fail_start", "fail_end", "promote_start", "promote_end", "read", "end",
                         "write", "serve"} <= kinds, kinds)
        self.assertTrue(all("m" in e and "t" in e for e in evs))
        self.assertTrue((self.tmp / "ev" / "config.json").is_file())

    def test_one_directory_per_trial(self):
        pair = Pair()
        self.addCleanup(pair.close)
        d = self.tmp / "once"
        cfgf = self.tmp / "c.json"
        cfgf.write_text(json.dumps(pair.config()))
        d.mkdir()
        (d / "events.jsonl").write_text("")
        r = subprocess.run([sys.executable, "-I", str(ROOT / "tools/dr/dr.py"), "run", str(cfgf), "--out", str(d)],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 2)
        self.assertIn("one directory per trial", r.stderr)


def ev(kind, m, **kw):
    return {"ev": kind, "m": m, "t": 1_800_000_000 + m, **kw}


def w(who, k, m, ok=True, sent=None, **kw):
    p = "p" if who == "primary" else "s"
    return ev("write", m, who=who, k=k, ok=ok, sent=sent if sent is not None else m - 0.01, lat=0.01,
              token=f"{p}-{k}", **kw)


def base(fence="provider", targets=None):
    return [ev("start", 0.0, mode="token", fence=fence, scenario="crash", name="x", targets=targets or {})]


class Arithmetic(unittest.TestCase):
    """measure() on made-up trials whose answers are worked out by hand."""

    def trial(self, writes_p, present, fence="provider", targets=None, extra=(), standby_first=20.0):
        evs = base(fence, targets) + [w("primary", k, m) for k, m in writes_p]
        evs += [ev("fail_start", 10.0), ev("fail_end", 10.5), ev("promote_start", 12.0),
                ev("promote_end", 18.0, ok=True, code=0)]
        evs += [w("standby", 1, standby_first), w("standby", 2, standby_first + 1)]
        evs += list(extra)
        evs.append(ev("read", 30.0, ok=True, tokens=sorted(present | {"s-1", "s-2"})))
        evs.append(ev("serve", 19.0, who="standby", ok=True, code=200, lat=0.01))
        r = dr.measure(sorted(evs, key=lambda e: e["m"]))
        return r, dr.verdict(r, targets or {})

    def test_a_lost_tail(self):
        # writes 1..9 at t=1..9; the standby has 1..6: 7, 8, 9 are lost; 9 acked at 9.0, 6 at 6.0
        r, v = self.trial([(k, float(k)) for k in range(1, 10)], {f"p-{k}" for k in range(1, 7)})
        self.assertEqual((r["rpo_writes"], r["rpo_seconds"], r["holes"]), (3, 3.0, 0))
        self.assertEqual(r["rto_write"], 10.0)                 # standby's first write at 20, failure at 10
        self.assertEqual(r["rto_serve"], 9.0)
        self.assertEqual(r["rto"], 10.0)
        self.assertEqual(r["promote_seconds"], 6.0)
        self.assertEqual(r["decision_seconds"], 1.5)
        self.assertEqual(r["last_ack_before_failure"], 1.0)
        self.assertTrue(v["ok"])

    def test_writes_acknowledged_during_the_failure_count_as_lost(self):
        # the primary still acknowledged 10 and 11 after the failure began (11.0 < promote 12.0): lost, not split
        r, _ = self.trial([(k, float(k)) for k in range(1, 12)], {f"p-{k}" for k in range(1, 10)})
        self.assertEqual(r["rpo_writes"], 2)
        self.assertEqual(r["acked_after_failure"], 2)
        self.assertEqual(r["split_brain"], 0)

    def test_nothing_lost(self):
        r, v = self.trial([(k, float(k)) for k in range(1, 10)], {f"p-{k}" for k in range(1, 10)})
        self.assertEqual((r["rpo_writes"], r["rpo_seconds"]), (0, 0.0))
        self.assertTrue(v["ok"])

    def test_everything_lost_counts_from_the_start(self):
        r, _ = self.trial([(k, float(k)) for k in range(1, 10)], set())
        self.assertEqual((r["rpo_writes"], r["rpo_seconds"]), (9, 9.0))

    def test_a_hole_fails(self):
        r, v = self.trial([(k, float(k)) for k in range(1, 10)], {f"p-{k}" for k in (1, 2, 3, 5, 6)})
        self.assertEqual(r["holes"], 1)                       # 4 is lost while 5 survived
        self.assertFalse(v["ok"])

    def test_a_standby_that_loses_its_own_writes_fails(self):
        evs = base() + [w("primary", 1, 1.0), ev("fail_start", 10.0), ev("fail_end", 10.0), ev("promote_start", 11.0),
                        ev("promote_end", 12.0, ok=True, code=0), w("standby", 1, 13.0), w("standby", 2, 14.0),
                        ev("read", 20.0, ok=True, tokens=["p-1", "s-1"])]
        r = dr.measure(evs)
        self.assertEqual(r["standby_lost"], 1)
        self.assertFalse(dr.verdict(r, {})["ok"])

    def test_targets(self):
        r, v = self.trial([(k, float(k)) for k in range(1, 10)], {f"p-{k}" for k in range(1, 7)},
                          targets={"rpo_seconds": 2, "rto_seconds": 5})
        self.assertFalse(v["ok"])
        self.assertEqual(len(v["fails"]), 2, v)

    def test_split_brain_is_after_the_standby_took_a_write(self):
        extra = [w("primary", 20, 25.0, sent=24.9)]
        r, v = self.trial([(k, float(k)) for k in range(1, 10)], {f"p-{k}" for k in range(1, 10)}, extra=extra)
        self.assertEqual((r["split_brain"], r["old_after_promote"]), (1, 1))
        self.assertFalse(v["ok"])
        r, v = self.trial([(k, float(k)) for k in range(1, 10)], {f"p-{k}" for k in range(1, 10)}, extra=extra,
                          fence="none")
        self.assertTrue(v["ok"])
        self.assertTrue(v["notes"])

    def test_unacknowledged_writes_that_landed_are_counted_apart(self):
        extra = [w("primary", 10, 10.2, ok=False, code="timeout")]
        r, _ = self.trial([(k, float(k)) for k in range(1, 10)], {f"p-{k}" for k in range(1, 11)}, extra=extra)
        self.assertEqual(r["unacknowledged_present"], 1)
        self.assertEqual(r["rpo_writes"], 0)

    def test_a_trial_that_measured_nothing_is_an_error(self):
        cases = {
            "no failure": base() + [w("primary", 1, 1.0)],
            "nothing before the failure": base() + [ev("fail_start", 1.0), ev("promote_start", 2.0),
                                                    ev("promote_end", 3.0, ok=True), w("standby", 1, 4.0),
                                                    ev("read", 5.0, ok=True, tokens=["s-1"])],
            "standby never wrote": base() + [w("primary", 1, 1.0), ev("fail_start", 2.0), ev("promote_start", 3.0),
                                             ev("promote_end", 4.0, ok=True), ev("gave_up", 9.0)],
            "no read": base() + [w("primary", 1, 1.0), ev("fail_start", 2.0), ev("promote_start", 3.0),
                                 ev("promote_end", 4.0, ok=True), w("standby", 1, 5.0)],
            "promote failed": base() + [w("primary", 1, 1.0), ev("fail_start", 2.0), ev("promote_start", 3.0),
                                        ev("promote_end", 4.0, ok=False, code=1), w("standby", 1, 5.0),
                                        ev("read", 6.0, ok=True, tokens=["p-1", "s-1"])],
        }
        for name, evs in cases.items():
            with self.subTest(name):
                r = dr.measure(evs)
                v = dr.verdict(r, {})
                self.assertTrue(r["errors"], r)
                self.assertFalse(v["ok"])
                self.assertFalse(v["measured"])

    def test_counter_arithmetic(self):
        evs = [ev("start", 0.0, mode="counter", fence="provider", targets={})]
        evs += [ev("write", float(v), who="primary", k=v, ok=True, sent=v - 0.01, lat=0.01, value=v) for v in range(1, 10)]
        evs += [ev("fail_start", 10.0), ev("fail_end", 10.0), ev("promote_start", 11.0), ev("promote_end", 12.0, ok=True),
                ev("write", 13.0, who="standby", k=1, ok=True, sent=12.99, lat=0.01, value=7)]   # 1..6 survived
        r = dr.measure(evs)
        self.assertEqual((r["rpo_writes"], r["rpo_seconds"]), (3, 3.0))

    def test_judge_over_trials_takes_the_worst(self):
        tmp = Path(tempfile.mkdtemp(prefix="dr-judge-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        for i, kept in enumerate((6, 8)):
            evs = base() + [w("primary", k, float(k)) for k in range(1, 10)]
            evs += [ev("fail_start", 10.0), ev("fail_end", 10.0), ev("promote_start", 11.0),
                    ev("promote_end", 12.0, ok=True), w("standby", 1, 13.0 + i),
                    ev("read", 20.0, ok=True, tokens=[f"p-{k}" for k in range(1, kept + 1)] + ["s-1"])]
            (tmp / str(i)).mkdir()
            (tmp / str(i) / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in evs) + '{"cut')
        doc, rc = dr.judge([tmp / "0", tmp / "1"])
        self.assertEqual(rc, 0)
        self.assertEqual(doc["summary"]["worst"]["rpo_writes"], 3)
        self.assertEqual(doc["summary"]["worst"]["rto_write"], 4.0)
        self.assertEqual(doc["summary"]["measured"], 2)


class Config(unittest.TestCase):
    def good(self, **kw):
        c = json.loads(json.dumps(dr.EXAMPLE))
        c.update(kw)
        return c

    def test_the_example_loads(self):
        c = dr.load_config(self.good())
        self.assertEqual(c["scenario"], "crash")

    def test_refusals(self):
        bad = {
            "scenario": self.good(scenario="meteor"),
            "fence": self.good(fence="hope"),
            "interval": self.good(interval=0),
            "no promote": self.good(hooks={"fail": {"cmd": ["true"]}}),
            "no token": self.good(primary={"write": {"cmd": ["write"]}}),
            "both": self.good(primary={"write": {"cmd": ["{token}"], "http": {"url": "http://x/"}}}),
            "url": self.good(primary={"write": {"http": {"url": "ftp://x/{token}"}}}),
            "target": self.good(targets={"uptime": 1}),
            "no read": self.good(standby={"write": {"cmd": ["w", "{token}"]}}),
            "list": self.good(primary=[1]),
        }
        for name, c in bad.items():
            with self.subTest(name), self.assertRaises(dr.ConfigError):
                dr.load_config(c)

    def test_counter_mode_needs_no_read_or_token(self):
        c = self.good(mode="counter", primary={"write": {"cmd": ["w"]}}, standby={"write": {"cmd": ["w"]}})
        self.assertEqual(dr.load_config(c)["mode"], "counter")


class Probes(unittest.TestCase):
    def test_a_command_and_its_timeout(self):
        r = dr.call({"cmd": [sys.executable, "-I", "-c", "import sys; print(sys.argv[1])", "{token}"], "timeout": 10}, "p-7")
        self.assertTrue(r["ok"])
        self.assertEqual(r["out"].strip(), "p-7")
        r = dr.call({"cmd": [sys.executable, "-I", "-c", "import time; time.sleep(5)"], "timeout": 0.3})
        self.assertEqual((r["ok"], r["code"]), (False, "timeout"))
        r = dr.call({"cmd": ["/nonexistent/dr-write"], "timeout": 1})
        self.assertFalse(r["ok"])

    def test_counter_and_token_output(self):
        self.assertEqual(dr.counter_value({"cmd": ["x"]}, "noise\n42\n"), 42)
        self.assertIsNone(dr.counter_value({"cmd": ["x"]}, "forty-two"))
        self.assertEqual(dr.counter_value({"http": {"url": "http://x/", "field": "n"}}, '{"n": 5}'), 5)
        self.assertIsNone(dr.counter_value({"http": {"url": "http://x/"}}, '{"value": true}'))
        self.assertEqual(dr.tokens_of({"cmd": ["x"]}, "p-1\n\np-2\n"), ["p-1", "p-2"])
        self.assertIsNone(dr.tokens_of({"http": {"url": "http://x/"}}, '{"tokens": "p-1"}'))

    @unittest.skipUnless(shutil.which("openssl"), "openssl")
    def test_https_reaches_one_address_under_the_urls_name(self):
        import ssl
        tmp = Path(tempfile.mkdtemp(prefix="dr-tls-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-days", "1", "-subj", "/CN=app.dr.test", "-addext", "subjectAltName=DNS:app.dr.test",
                        "-keyout", str(tmp / "k.pem"), "-out", str(tmp / "c.pem")], check=True, capture_output=True)
        seen = {}

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                seen["host"] = self.headers.get("Host")
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tmp / "c.pem", tmp / "k.pem")
        names = []
        ctx.sni_callback = lambda s, name, c: names.append(name)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        port = httpd.server_address[1]
        h = {"url": f"https://app.dr.test:{port}/healthz", "address": "127.0.0.1", "ca": str(tmp / "c.pem")}
        r = dr.call({"http": h, "timeout": 5})
        self.assertTrue(r["ok"], r)
        self.assertEqual(seen["host"], f"app.dr.test:{port}")
        self.assertIn("app.dr.test", names)
        r = dr.call({"http": {**h, "ca": None}, "timeout": 5})       # the system's roots do not know it
        self.assertFalse(r["ok"])
        self.assertIn("SSL", str(r["code"]) + r["err"])
        r = dr.call({"http": {**h, "url": f"https://other.dr.test:{port}/"}, "timeout": 5})  # wrong name
        self.assertFalse(r["ok"])


if __name__ == "__main__":
    unittest.main()
