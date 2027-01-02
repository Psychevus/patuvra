"""Events, deploys and requests to a collector of the owner's, in OpenTelemetry's form (W-G-OBSERVE). The receiver here is a real one over HTTP;
the forms are held against what opentelemetry-proto says (tests/fixtures/otlp-1.json: names and types of the fields that are used)."""
import argparse
import gzip
import http.server
import json
import os
import re
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

from test_edge_handover import CADDY, Proxy
from test_edge_reliability import pctl, routing

import cmd_platform
import doctor
import otlp
import redaction
import telemetry

NOW = 1798632000.0                                                 # 2026-12-30T12:00:00Z
REL = "a" * 64
FIELDS = json.loads((Path(__file__).resolve().parents[1] / "fixtures" / "otlp-1.json").read_text())


def access(i: int, t: float, *, host: str = "shop.example.org", status: int = 200, method: str = "GET", uri: str = "/a?token=x", **more) -> str:
    return json.dumps({"level": "info", "ts": t, "logger": "http.log.access", "msg": "handled request", "duration": 0.25, "status": status, "size": 5,
                       "request": {"remote_ip": "203.0.113.9", "client_ip": "203.0.113.9", "proto": "HTTP/2.0", "method": method, "host": host, "uri": uri,
                                   "headers": {"User-Agent": ["Mozilla"], "X-Forwarded-Proto": ["https"], **more.pop("headers", {})}},
                       "resp_headers": {"X-Paas-Release": [REL]}, **more})


class Receiver:
    """Takes what it is told to: `answers` is used up from the front, then everything is taken."""

    def __init__(self, test):
        self.got, self.heads, self.answers = [], [], []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = gzip.decompress(self.rfile.read(int(self.headers["Content-Length"])))
                outer.heads.append(dict(self.headers))
                code, answer, heads = outer.answers.pop(0) if outer.answers else (200, {}, {})
                if callable(code):
                    code = code(body)
                if code == 200:
                    outer.got.append((self.path, json.loads(body)))
                said = json.dumps(answer).encode()
                self.send_response(code)
                for k, v in {"Content-Type": "application/json", "Content-Length": str(len(said)), **heads}.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(said)

            def log_message(self, *a):
                pass
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        test.addCleanup(self.srv.server_close)
        test.addCleanup(self.srv.shutdown)
        self.url = f"http://127.0.0.1:{self.srv.server_port}/otlp"

    def items(self, kind: str) -> list[dict]:
        """The spans or log records, each with the service it is of."""
        outer, inner, items, _ = otlp.SIGNALS[kind]
        return [{**x, "service": of(r["resource"])["service.name"], "env": of(r["resource"]).get("deployment.environment.name")}
                for path, body in self.got if path == f"/otlp/v1/{kind}" for r in body[outer] for s in r[inner] for x in s[items]]


def of(x: dict) -> dict:
    return {a["key"]: next(iter(a["value"].values())) for a in x["attributes"]}


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        for d in ("etc/keys", "state", "log"):
            (self.t / d).mkdir(parents=True)
        self.conf = self.t / "etc/platform.toml"
        self.conf.write_text('[platform]\ndomain = "example.org"\n\n[policy]\nmax_cpus = 2\n')
        self.log, self.events, self.now, self.told, self.routed, self.learned = self.t / "log/access.log", self.t / "state/events.jsonl", NOW, [], [], []
        self.log.write_text(access(0, NOW - 60) + "\n")
        self.events.write_text(json.dumps({"ts": "2026-12-30T11:00:00Z", "event": "old"}) + "\n")
        self.ctx = types.SimpleNamespace(state=self.t / "state", p={"domain": "example.org"}, event=lambda kind, **kw: self.told.append((kind, kw)))
        import contextlib
        for m in (mock.patch.object(pctl, "now", lambda: self.now), mock.patch.object(pctl, "CONF_PATH", self.conf), mock.patch.object(telemetry, "ACCESS_LOG", str(self.log)),
                  mock.patch.object(pctl, "locked", lambda ctx: contextlib.nullcontext()), mock.patch.object(pctl, "apply_routes", lambda ctx, r: self.routed.append(otlp.traced(ctx.p))),
                  mock.patch.object(pctl, "routes_table", lambda ctx: {"shop/production": {"hosts": ["shop.example.org", "*.shop.example.org"]}}),
                  mock.patch.object(pctl, "load_redactions", lambda ctx, app, env: (self.learned.append((app, env)), redaction.KNOWN.add("correct-horse-battery"))),
                  mock.patch.object(redaction, "KNOWN", set()), mock.patch.object(telemetry, "REACHED_S", 1)):
            self.enterContext(m)
        self.to = Receiver(self)

    def configure(self, **kw):
        args = argparse.Namespace(**{"set": None, "off": False, "test": False, "headers": None, "requests": None, "events": None, "traceparent": None, **kw})
        telemetry.configure(pctl, self.ctx, args, "test")

    def write(self, *lines, to=None):
        with (to or self.log).open("a") as f:
            f.write("".join(x + "\n" for x in lines))

    def minute(self, **kw):
        self.now += 60
        return telemetry.run(pctl, self.ctx, **kw)


class What(Base):
    def test_a_request_a_deploy_and_an_event(self):
        self.configure(set=self.to.url)
        self.minute()
        self.assertEqual(self.to.got, [], "what was there before is not sent")
        run = "f" * 31 + "0"
        self.write(access(1, NOW + 61.5), access(2, NOW + 62, status=503, uri="/pay", host="eu.shop.example.org:443"), access(3, NOW + 63, host="scanner.example.org"),
                   '{"logger": "other"}', "torn")
        self.write(json.dumps({"ts": "2026-12-30T12:01:05Z", "event": "deploy.failed", "run": run, "app": "shop", "env": "production", "release": REL, "seconds": 12.5, "stage": "health", "health": "GET / answered 500"}),
                   json.dumps({"ts": "2026-12-30T12:01:06Z", "event": "backup.succeeded", "run": "x", "files": ["a", 1], "ok": True, "took": 1.5, "none": None}), to=self.events)
        self.minute()
        a, b = self.to.items("traces")[-2:] if self.to.items("traces")[0]["name"] == "deploy" else self.to.items("traces")[:2]
        self.assertEqual((a["service"], a["env"], a["name"], a["kind"], a["startTimeUnixNano"], a["endTimeUnixNano"]),
                         ("shop-edge", "production", "GET", 2, "1798632061250000000", "1798632061500000000"))
        self.assertEqual(of(a), {"http.request.method": "GET", "url.path": "/a", "url.scheme": "https", "server.address": "shop.example.org", "http.response.status_code": "200",
                                 "network.protocol.version": "2", "paas.release": REL})
        self.assertNotIn("status", a)
        self.assertEqual((b["status"], of(b)["error.type"], of(b)["server.address"]), ({"code": 2}, "503", "eu.shop.example.org"))
        everything = json.dumps(self.to.got)
        for private in ("203.0.113.9", "Mozilla", "token", "scanner"):
            self.assertNotIn(private, everything, "who the visitor is, and what they asked with, stays here")
        d = next(x for x in self.to.items("traces") if x["name"] == "deploy")
        self.assertEqual((d["service"], d["traceId"], int(d["endTimeUnixNano"]) - int(d["startTimeUnixNano"]), d["status"]), ("shop", run, 12_500_000_000, {"code": 2, "message": "GET / answered 500"}))
        one, two = self.to.items("logs")
        self.assertEqual((one["eventName"], one["severityNumber"], one["traceId"], one["service"]), ("deploy.failed", 17, run, "shop"))
        self.assertIn("Deploy failed: shop/production - GET / answered 500", one["body"]["stringValue"])
        self.assertEqual((two["service"], two["env"], two["severityNumber"], of(two)["paas.files"], of(two)["paas.ok"], of(two)["paas.took"]), ("patuvra", None, 9, '["a", 1]', True, 1.5))
        self.assertNotIn("traceId", two, "not every id is a trace's")

    def test_the_form_is_the_one_the_receivers_know(self):
        self.configure(set=self.to.url)
        self.minute()
        self.write(access(1, NOW + 61, headers={"Traceparent": [f"00-{'1' * 32}-{'2' * 16}-01"]}), access(2, NOW + 62, status=500))
        self.write(json.dumps({"ts": "2026-12-30T12:01:05Z", "event": "deploy.failed", "run": "f" * 32, "app": "shop", "env": "production", "seconds": 2, "error": "x"}), to=self.events)
        self.minute()

        def check(message: str, x: dict):
            for k, v in x.items():
                kind = FIELDS[message][k]                                       # KeyError: no such field
                many, kind = kind.endswith("[]"), kind.removesuffix("[]")
                for y in v if many else [v]:
                    if kind in FIELDS:
                        check(kind, y)
                    else:
                        self.assertRegex(json.dumps(y), {"string": r'^".*"$', "bool": "^(true|false)$", "double": r"^-?[0-9.e+-]+$", "enum": r"^\d+$", "int64": r'^"-?\d+"$', "id16": '^"[0-9a-f]{32}"$',
                                                         "id8": '^"[0-9a-f]{16}"$'}[kind], (message, k))
        self.assertEqual({path for path, _ in self.to.got}, {"/otlp/v1/logs", "/otlp/v1/traces"})
        for path, body in self.to.got:
            check("Traces" if path.endswith("traces") else "Logs", body)
        self.assertEqual({(h["Content-Type"], h["Content-Encoding"], h["User-Agent"]) for h in self.to.heads}, {("application/json", "gzip", "patuvra-otlp")})

    def test_a_trace_that_is_there_already(self):
        def span(**kw):
            return otlp.request(json.loads(access(1, NOW, **kw)), routing.AGAIN, 7, 9)
        theirs, ours = f"00-{'1' * 32}-{'2' * 16}-01", f"00-{'3' * 32}-{'4' * 16}-01"
        got = span(headers={"Traceparent": [theirs]}, trace=theirs)
        self.assertEqual((got["traceId"], got["parentSpanId"]), ("1" * 32, "2" * 16))
        self.assertNotIn(got["spanId"], ("2" * 16, "0" * 16))
        got = span(trace=ours)
        self.assertEqual((got["traceId"], got["spanId"], "parentSpanId" in got), ("3" * 32, "4" * 16, False), "the id that the app was given")
        got = span(headers={"Traceparent": [ours], routing.AGAIN: ["1"]}, trace=ours)
        self.assertEqual((got["traceId"], got["spanId"], "parentSpanId" in got), ("3" * 32, "4" * 16, False), "handed over by the front door to itself")
        for bad in (f"00-{'0' * 32}-{'2' * 16}-01", "00-xyz", theirs + "-more", [theirs, theirs], f"ff-{'1' * 32}-{'2' * 16}-01"):
            self.assertNotIn("parentSpanId", span(headers={"Traceparent": bad if isinstance(bad, list) else [bad]}), bad)
        self.assertEqual(span(), span(), "the same line has the same ids")

    def test_odd_requests(self):
        for kw, want in (({"method": "PROPFIND"}, {"name": "HTTP", "http.request.method": "_OTHER", "http.request.method_original": "PROPFIND"}),
                         ({"status": 0}, {"name": "GET", "error.type": "_OTHER", "http.response.status_code": None}), ({"status": 404}, {"error.type": None}), ({"host": "[::1]:8080"}, {"server.address": "[::1]"})):
            got = otlp.request(json.loads(access(1, NOW, **kw)), routing.AGAIN, 1, 2)
            for k, v in want.items():
                self.assertEqual(got["name"] if k == "name" else of(got).get(k), v, (kw, k))

    def test_values(self):
        for v, want in ((True, {"boolValue": True}), (1 << 70, {"stringValue": str(1 << 70)}), (5, {"intValue": "5"}), (float("nan"), {"stringValue": "nan"}), ("x" * 5000, {"stringValue": "x" * 2000}), ({"a": 1}, {"stringValue": '{"a": 1}'})):
            self.assertEqual(otlp.value(v), want)

    def test_the_names_of_the_settings_are_known(self):
        import knownkeys
        self.assertLessEqual({"otlp_url", "otlp_requests", "otlp_events", "otlp_traceparent"}, knownkeys.PLATFORM)

    def test_known_secrets_do_not_leave(self):
        self.configure(set=self.to.url)
        self.minute()
        self.write(access(1, NOW + 61, uri="/reset/correct-horse-battery"), access(2, NOW + 62, uri="/x"))
        self.minute()
        self.assertEqual([of(x)["url.path"] for x in self.to.items("traces")], ["/reset/[REDACTED]", "/x"])
        self.assertEqual(self.learned, [("shop", "production")])

    def test_a_key_over_two_events_does_not_spoil_what_is_between(self):
        self.configure(set=self.to.url)
        self.minute()
        begin, end = "-----BEGIN PRIVATE " + "KEY-----", "-----END PRIVATE " + "KEY-----"
        self.write(*(json.dumps({"ts": "2026-12-30T12:01:05Z", "event": "a", "app": "shop", "env": "production", "said": s})
                     for s in (begin + "abc", "between", end, begin + "xyz" + end, "with correct-horse-battery")), to=self.events)
        st = self.minute()
        self.assertEqual([of(x)["paas.said"] for x in self.to.items("logs")], [begin + "abc", "between", end, "[REDACTED]", "with [REDACTED]"])
        self.write(json.dumps({"ts": "2026-12-30T12:02:05Z", "event": "deploy.failed", "app": "shop", "env": "production", "own": begin, "error": "said correct-horse-battery", "seconds": 1, "z": end}), to=self.events)
        self.minute()
        last = of(self.to.items("logs")[-1])
        self.assertEqual((last["paas.own"], last["paas.error"], last["paas.z"]), (begin, "said [REDACTED]", end), "from the words into the fields: each for itself")
        self.assertEqual(st["sent"]["events"], 5)


class HowMany(Base):
    def test_a_share_and_every_error(self):
        self.configure(set=self.to.url, requests="0.25", events="off")
        self.minute()
        self.write(*(access(i, NOW + 61 + i / 1000, status=500 if i % 100 == 0 else 200) for i in range(3000)))
        st = self.minute()
        got = self.to.items("traces")
        self.assertEqual(sum(otlp.failed(x) for x in got), 30)
        self.assertTrue(600 < len(got) - 30 < 900, len(got))
        self.assertEqual(st["sent"], {"requests": len(got)})
        self.assertEqual(self.to.items("logs"), [])
        self.assertTrue(otlp.kept("f" * 32, 1.0))
        self.assertFalse(otlp.kept("0" * 32, 0.0))

    def test_errors_only_none_and_nothing_when_off(self):
        self.configure(set=self.to.url, requests="errors")
        self.minute()
        self.write(access(1, NOW + 61), access(2, NOW + 62, status=502))
        self.minute()
        self.assertEqual([of(x)["http.response.status_code"] for x in self.to.items("traces")], ["502"])
        self.configure(requests="none")
        self.write(access(3, NOW + 120, status=502))
        self.minute()
        self.assertEqual(len(self.to.items("traces")), 1)
        self.configure(requests="all")
        self.minute()
        self.write(access(4, NOW + 200))
        self.minute()
        self.assertEqual(len(self.to.items("traces")), 2, "what came while it was off is not sent afterwards")
        self.configure(off=True)
        self.write(access(5, NOW + 300))
        self.configure(set=self.to.url)
        self.write(access(6, NOW + 301, uri="/first"))
        self.minute()
        self.assertEqual([of(x)["url.path"] for x in self.to.items("traces")][2:], ["/first"], "from the moment it is set")
        self.configure(off=True)
        self.assertFalse((self.ctx.state / telemetry.STATE).exists())
        self.assertIsNone(self.minute())
        self.assertEqual(telemetry.status(pctl, self.ctx), {"configured": False})

    def test_a_server_that_does_not_use_it_does_not_even_load_it(self):
        import subprocess
        import sys
        code = ("import sys, types; sys.path[:0] = sys.argv[1:]; import pctl, cmd_platform, samples, contextlib, aside\n"
                "from unittest import mock\nran = []\ncmd_platform.pctl = pctl\n"
                "@contextlib.contextmanager\ndef part(p, ctx, name, unread=None):\n    ran.append(name)\n    with contextlib.suppress(Exception): yield\n"
                "aside.part, samples.collect = part, lambda *a: 0\n"
                "for p in ({}, {'otlp_url': 'https://x.example'}):\n"
                "    with mock.patch.object(pctl, 'external_watch', lambda c: 0), mock.patch.object(pctl, 'network_intel', lambda c: 0), mock.patch.object(pctl, 'audit_cached', lambda *a: 0), mock.patch.object(pctl, 'situation_brief', lambda *a, **k: 0):\n"
                "        cmd_platform.cmd_metrics(types.SimpleNamespace(p=p, repo=types.SimpleNamespace(exists=lambda: False)), types.SimpleNamespace(action='collect'), lambda *a: 0, 'admin', 'x')\n"
                "    print('telemetry' in sys.modules, 'what is sent to your collector' in ran)\n")
        out = subprocess.run([sys.executable, "-c", code, str(Path(pctl.__file__).parent)], capture_output=True, text=True, check=True, env={**os.environ, "PAAS_CONF": str(self.conf)}).stdout
        self.assertEqual(out.split("\n")[:2], ["False False", "True True"])


class Trouble(Base):
    def setUp(self):
        super().setUp()
        self.configure(set=self.to.url, events="off")
        self.minute()

    def paths(self) -> list[str]:
        return [of(x)["url.path"] for x in self.to.items("traces")]

    def test_an_address_that_is_away_gets_it_later_and_once(self):
        self.to.answers = [(503, {"message": "busy"}, {}), (503, {}, {})]
        self.write(access(1, NOW + 61, uri="/1"))
        st = self.minute()
        self.assertEqual((st["failing"]["times"], st["failing"]["why"]), (1, '503 Service Unavailable {"message": "busy"}'))
        self.write(access(2, NOW + 121, uri="/2"))
        self.minute()
        st = self.minute()
        self.assertEqual(st["failing"]["times"], 2, "one minute after the first time, two after the second")
        self.assertEqual(len(self.to.answers), 0)
        self.minute()
        self.assertEqual(self.paths(), ["/1", "/2"])
        self.assertNotIn("failing", telemetry.read(self.ctx))

    def test_it_waits_as_long_as_it_is_asked_to(self):
        self.to.answers = [(429, {}, {"Retry-After": "240"})]
        self.write(access(1, NOW + 61, uri="/1"))
        for _ in range(4):
            self.minute()
            self.assertEqual(self.paths(), [])
        self.minute()
        self.assertEqual(self.paths(), ["/1"])

    def test_nobody_there(self):
        self.to.srv.shutdown()
        self.to.srv.server_close()
        self.write(access(1, NOW + 61))
        st = self.minute()
        self.assertIn("refused", st["failing"]["why"])
        self.assertEqual(st["sent"].get("requests", 0), 0)
        for _ in range(16):
            self.minute()
        f = [x for x in doctor.CHECKS if x[0] == "what is sent to a collector"]
        self.assertEqual(len(f), 1)
        found = telemetry.findings(pctl, self.ctx)
        self.assertEqual([(x["severity"], x["title"]) for x in found], [("medium", "Your collector takes nothing from this server")])
        self.assertIn("NOT TAKEN since", telemetry.human(telemetry.status(pctl, self.ctx)))

    def test_a_wrong_key_loses_nothing_and_is_named(self):
        self.to.answers = [(401, {}, {})] * 3
        self.write(access(1, NOW + 61, uri="/1"))
        while self.to.answers:
            st = self.minute()
        self.assertGreater(st["wait"], 200)
        self.assertTrue(st["failing"]["unset"])
        key = self.t / "key"
        key.write_text("Authorization: Bearer abc\nX-Scope: a b\n")
        self.to.answers = []
        self.configure(headers=str(key))
        self.minute()
        self.assertEqual(self.paths(), ["/1"])
        self.assertEqual((self.to.heads[-1]["Authorization"], self.to.heads[-1]["X-Scope"]), ("Bearer abc", "a b"))
        self.assertEqual((self.conf.parent / "keys/otlp-headers").stat().st_mode & 0o777, 0o600)
        self.assertEqual(telemetry.status(pctl, self.ctx)["headers"], ["Authorization", "X-Scope"])
        self.assertNotIn("abc", str(self.told) + telemetry.human(telemetry.status(pctl, self.ctx)) + self.conf.read_text())
        self.configure(set=self.to.url + "2")
        self.assertFalse((self.conf.parent / "keys/otlp-headers").exists(), "the key of one address is not sent to another")

    def test_what_is_refused_is_counted_and_not_sent_again(self):
        self.to.answers = [(400, {"message": "bad span"}, {}), (200, {"partialSuccess": {"rejectedSpans": "1", "errorMessage": "too old"}}, {})]
        self.write(access(1, NOW + 61, uri="/1"))
        st = self.minute()
        self.assertEqual((st["refused"]["n"], st["sent"]["requests"]), (1, 0))
        self.write(access(2, NOW + 121, uri="/2"), access(3, NOW + 122, uri="/3"))
        st = self.minute()
        self.assertEqual((st["refused"]["n"], st["refused"]["why"], st["sent"]["requests"]), (2, "too old", 1))
        self.minute()
        self.assertEqual(self.paths(), ["/2", "/3"])
        self.assertIn("Your collector refuses some of what it is sent", [x["title"] for x in telemetry.findings(pctl, self.ctx)])

    def test_a_batch_that_is_too_large_is_cut(self):
        """413, or 400: that is what OpenTelemetry's own collector (0.167) answers to one over its max_request_body_size."""
        for code in (413, 400):
            with self.subTest(code=code):
                self.to.got.clear()
                self.to.answers = [(lambda body, code=code: code if len(body) > 60_000 else 200, {}, {})] * 100
                self.write(*(access(i, self.now + 1 + i / 1000, uri=f"/{i}") for i in range(500)))
                st = self.minute()
                self.assertEqual((len(set(self.paths())), len(self.paths())), (500, 500))
                self.assertNotIn("refused", st)
                self.assertLess(100 - len(self.to.answers), 40, "it does not go on with single lines")

    def test_one_line_that_is_refused_takes_no_other_with_it(self):
        self.to.answers = [(lambda body: 400 if b"/bad" in body else 200, {"message": "no"}, {})] * 100
        self.write(*(access(i, NOW + 61 + i / 1000, uri="/bad" if i == 137 else f"/{i}") for i in range(300)))
        st = self.minute()
        self.assertEqual((st["sent"]["requests"], st["refused"]["n"], sorted(map(int, (x[1:] for x in self.paths())))), (299, 1, [i for i in range(300) if i != 137]))
        self.assertLess(100 - len(self.to.answers), 30, "and what comes after it goes in larger pieces again")

    def test_a_collector_that_refuses_everything_is_not_asked_for_each_line(self):
        self.to.answers = [(400, {"message": "no"}, {})] * 1000
        self.write(*(access(i, NOW + 61 + i / 1000) for i in range(3000)))
        st = self.minute()
        self.assertEqual((st["refused"]["n"], st["sent"]["requests"]), (3000, 0))
        self.assertLess(1000 - len(self.to.answers), 200)

    def test_the_log_is_turned_over(self):
        self.write(access(1, NOW + 61, uri="/1"))
        self.log.rename(self.log.with_name("access-2026-12-30T12-01-05.log"))
        self.log.write_text(access(2, NOW + 66, uri="/2") + "\n" + access(3, NOW + 67, uri="/3")[:40])
        self.minute()
        self.assertEqual(self.paths(), ["/1", "/2"], "a line that is not whole yet waits")
        self.write(access(3, NOW + 67, uri="/3")[40:])
        st = self.minute()
        self.assertEqual(self.paths(), ["/1", "/2", "/3"])
        self.assertNotIn("lost", st)

    def test_what_was_turned_over_before_it_could_be_sent_is_named(self):
        self.write(access(1, NOW + 61, uri="/1"))
        self.minute()
        for n in ("a", "b"):                                                      # twice, and only one is kept
            self.log.rename(self.log.with_name("access-old.log"))
            self.log.write_text(access(2, NOW + 150, uri=f"/{n}") + "\n")
        self.log.with_name("access-old.log").unlink()
        st = self.minute()
        self.assertEqual(self.paths(), ["/1", "/b"])
        self.assertEqual((st["lost"]["kind"], st["lost"]["from"], st["lost"]["to"]), ("requests", NOW + 120, NOW + 150))
        self.assertIn("never reached", telemetry.findings(pctl, self.ctx)[0]["title"])

    def test_a_damaged_record_is_no_silence(self):
        (self.ctx.state / telemetry.STATE).write_text("{torn")
        self.write(access(1, NOW + 61, uri="/1"))
        st = self.minute()
        self.assertIn("could not be read", st["lost"]["why"])
        self.assertIn("could not be read", telemetry.human(telemetry.status(pctl, self.ctx)))
        self.write(access(2, NOW + 121, uri="/2"))
        self.minute()
        self.assertEqual(self.paths(), ["/2"])

    def test_more_than_a_minute_can_take_goes_on_in_the_next(self):
        self.write(*(access(i, NOW + 61, uri=f"/{i}") for i in range(2500)))
        with mock.patch.object(telemetry.time, "monotonic", side_effect=[0, 0, 5, 11, 12, 13]):
            st = self.minute()
        self.assertEqual(st["sent"]["requests"], 2000)
        self.minute()
        self.assertEqual(self.paths(), [f"/{i}" for i in range(2500)])

    def test_later_and_later_is_named(self):
        self.write(access(1, NOW + 61, uri="/1"), access(2, NOW + 62, uri="/2"))
        self.now += 3600
        with mock.patch.object(telemetry, "BATCH", 1), mock.patch.object(telemetry.time, "monotonic", side_effect=[0, 0, 11, 12]):
            self.minute()
        self.assertEqual([x["title"] for x in telemetry.findings(pctl, self.ctx)], ["Your collector gets the requests later and later"])


class Setting(Base):
    def test_addresses_and_shares(self):
        for good in ("https://otlp.example.com/otlp/", "http://127.0.0.1:4318", "http://10.1.2.3:4318", "http://localhost:4318"):
            self.assertEqual(telemetry.check_url(good), good.rstrip("/"))
        for bad in ("http://otlp.example.com", "http://8.8.8.8", "ftp://x", "https://user:pw@x.example", "https://x.example/v1/traces", "http://127.0.0.1:4318/v1/logs", "https://x.example?key=1", "x"):
            with self.subTest(bad=bad), self.assertRaises(telemetry.TelemetryError):
                telemetry.check_url(bad)
        for bad in ("0", "2", "some", "-1", "nan"):
            with self.subTest(bad=bad), self.assertRaises(telemetry.TelemetryError):
                telemetry.share(bad)

    def test_headers(self):
        for bad in ("Authorization", "A b: c", "X: a\r\nY", "Host: x", "X:"):
            with self.subTest(bad=bad), self.assertRaises(telemetry.TelemetryError):
                telemetry.parse_headers(bad.replace("\r\n", "\x01"))

    def test_the_settings_and_nothing_else_are_written_and_the_front_door_is_told(self):
        self.configure(set=self.to.url, requests="0.5")
        self.assertEqual(self.conf.read_text(), f'[platform]\ndomain = "example.org"\notlp_url = "{self.to.url}"\notlp_requests = 0.5\n\n[policy]\nmax_cpus = 2\n')
        self.assertEqual(self.routed, [True])
        self.configure(requests="all")
        self.assertEqual(self.routed, [True], "nothing changed for the front door")
        self.configure(traceparent="off")
        self.configure(traceparent="on")
        self.configure(requests="none")
        self.assertEqual(self.routed, [True, False, True, False])
        self.assertEqual(self.told[0], ("telemetry.configured", {"address": self.to.url, "by": "test", "changed": ["otlp_url", "otlp_requests"]}))
        self.configure(off=True)
        with self.assertRaisesRegex(telemetry.TelemetryError, "no address"):
            self.configure(requests="all")

    def test_the_command(self):
        said = []
        self.enterContext(mock.patch.object(cmd_platform, "pctl", pctl))
        args = argparse.Namespace(set=self.to.url, off=False, test=False, headers=None, requests=None, events=None, traceparent=None)
        self.assertEqual(cmd_platform.cmd_telemetry(self.ctx, args, lambda d, h: said.append((d, h)), "admin", "x"), 0)
        self.assertIn("test, traces: taken", said[0][1])
        self.assertEqual([p for p, _ in self.to.got], ["/otlp/v1/logs", "/otlp/v1/traces"])
        args.set, args.test, self.to.answers = None, True, [(403, {}, {})]
        self.assertEqual(cmd_platform.cmd_telemetry(self.ctx, args, lambda d, h: said.append((d, h)), "admin", "x"), 1)
        self.assertIn("test, logs: NOT TAKEN: 403", said[1][1])
        with self.assertRaisesRegex(pctl.PctlError, "admin role"):
            cmd_platform.cmd_telemetry(self.ctx, args, None, "deploy", "x")


@unittest.skipUnless(CADDY, "needs the proxy binary: PAAS_TEST_CADDY=/path/to/caddy")
class TheFrontDoor(Proxy):
    """The trace as a real proxy makes it, and the span that comes of its log line."""
    on = {"otlp_url": "https://x.example"}

    def config(self, *more):
        with mock.patch.dict(self.ctx.p, self.on):
            return super().config(*more)

    def spans(self) -> list[dict]:
        time.sleep(0.2)
        return [otlp.request(x, routing.AGAIN, i) for i, x in enumerate(self.logged())]

    def test_the_app_is_given_the_trace_that_is_sent(self):
        self.app()
        got = [json.loads(self.ask(f"/{i}")[2])["trace"] for i in range(3)]
        spans = self.spans()
        self.assertEqual(got, [[f"00-{s['traceId']}-{s['spanId']}-01"] for s in spans])
        self.assertEqual(len({s["traceId"] for s in spans}), 3)
        self.assertNotIn("parentSpanId", spans[0])
        self.assertEqual(of(spans[0])["paas.release"], "e" * 64)

    def test_a_visitors_own_trace_is_left_as_it_is(self):
        self.app()
        theirs = f"00-{'1' * 32}-{'2' * 16}-00"
        self.assertEqual(json.loads(self.ask("/", Traceparent=theirs)[2])["trace"], [theirs])
        self.assertEqual(json.loads(self.ask("/", Traceparent="00-nonsense")[2])["trace"][0][:3], "00-")
        a, b = self.spans()
        self.assertEqual((a["traceId"], a["parentSpanId"]), ("1" * 32, "2" * 16))
        self.assertNotIn("parentSpanId", b)

    def test_nothing_of_it_when_it_is_off(self):
        self.app()
        self.on = {}
        self.load()
        time.sleep(0.2)                                            # what a connection made in the very instant of a reload can meet: docs/architecture.md
        self.assertIsNone(json.loads(self.ask("/off")[2])["trace"])
        time.sleep(0.2)
        self.assertNotIn("trace", self.logged()[-1])

    def test_handed_over_by_the_front_door_to_itself(self):
        """The same trace before and after (R15-54), and one line."""
        got = self.meanwhile([(("/waits",), {})])
        time.sleep(0.6)
        self.load("b")
        srv = self.app()
        for t in self.threads:
            t.join(20)
        self.assertEqual((got[0][0], srv.seen), (200, ["/waits"]))
        span, = self.spans()
        self.assertEqual(json.loads(got[0][2])["trace"], [f"00-{span['traceId']}-{span['spanId']}-01"])
        self.assertNotIn("parentSpanId", span)


if __name__ == "__main__":
    unittest.main()
