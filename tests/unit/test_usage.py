"""What each app used, by the hour (W-K-ORG, docs/usage.md): counted from the kernel's own figures and the front door's log, written down once, sent
until it is taken. The receiver is a real one over HTTP and checks the signature with code of its own, after the Standard Webhooks specification."""
import argparse
import base64
import contextlib
import hashlib
import hmac
import http.server
import json
import os
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

from test_edge_reliability import pctl

import clock
import orgs
import usage

HOUR0 = 1798632000                                                 # 2026-12-30T12:00:00Z
GIB = 1 << 30


def signed(secret: str, heads: dict, body: bytes) -> bool:
    """As a receiver does it: the text of the specification, not the platform's code."""
    h = {k.lower(): v for k, v in heads.items()}
    want = base64.b64encode(hmac.new(base64.b64decode(secret[6:]), h["webhook-id"].encode() + b"." + h["webhook-timestamp"].encode() + b"." + body, hashlib.sha256).digest()).decode()
    return any(s.split(",", 1) == ["v1", want] for s in h["webhook-signature"].split(" "))


class Receiver:
    def __init__(self, test):
        self.got, self.heads, self.bodies, self.answers = [], [], [], []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                code = outer.answers.pop(0) if outer.answers else 202
                outer.heads.append({k.capitalize(): v for k, v in self.headers.items()})
                outer.bodies.append(body)
                if code < 300:
                    outer.got += json.loads(body)
                self.send_response(code)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"no")

            def log_message(self, *a):
                pass
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        test.addCleanup(self.srv.server_close)
        test.addCleanup(self.srv.shutdown)
        self.url = f"http://127.0.0.1:{self.srv.server_port}/usage"


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        for d in ("etc/keys", "state", "log", "run/cache"):
            (self.t / d).mkdir(parents=True)
        self.conf = self.t / "etc/platform.toml"
        self.conf.write_text('[platform]\ndomain = "example.org"\n\n[policy]\nmax_cpus = 2\n')
        self.log = self.t / "log/access.log"
        self.log.write_text("")
        self.now, self.told, self.cs, self.size, self.db, self.docker = float(HOUR0), [], {}, {}, {"users": {}, "invites": {}, "orgs": {}}, True
        self.ctx = types.SimpleNamespace(state=self.t / "state", run=self.t / "run", p={"domain": "example.org", "usage": True, "instance_name": "Box One"}, event=lambda kind, **kw: self.told.append((kind, kw)))
        self.hosts = {"shop/production": {"hosts": ["shop.example.org", "*.shop.example.org"]}, "blog/production": {"hosts": ["blog.example.org"]}}
        for m in (mock.patch.object(pctl, "now", lambda: self.now), mock.patch.object(pctl, "CONF_PATH", self.conf), mock.patch.object(pctl, "EDGE_ACCESS_LOG", self.log),
                  mock.patch.object(pctl, "locked", lambda ctx: contextlib.nullcontext()), mock.patch.object(pctl, "routes_table", lambda ctx: self.hosts),
                  mock.patch.object(pctl, "containers", self.containers), mock.patch.object(pctl, "cgroup_memory", lambda cid: self.cs[cid]["mem"]),
                  mock.patch.object(pctl, "cgroup_cpu", lambda cid: {"usage_usec": self.cs[cid]["cpu"]} if self.cs[cid]["cpu"] is not None else {}),
                  mock.patch.object(usage, "_measured", self.measured), mock.patch.object(clock, "doubt", lambda p, ctx: ""), mock.patch("users.load", lambda legacy=None: self.db)):
            self.enterContext(m)
        self.to = Receiver(self)

    def containers(self, labels, all_=True, jobs=False):
        self.assertEqual((labels, jobs), (["paas.app"], True), "jobs use the server too")
        if not self.docker:
            raise pctl.PctlError("Docker does not answer")
        return [{"Id": i, "Config": {"Labels": {"paas.app": c["app"], "paas.env": "production"}}, "State": {"StartedAt": pctl.iso(c["since"])}} for i, c in self.cs.items()]

    def measured(self, p, ctx, key):
        n = self.size.get(key, 0)
        if n is None:
            raise OSError("no such volume")
        return n

    def run_(self, cid: str, app: str = "shop", cpu=0, mem=GIB, since=None):
        self.cs[cid] = {"app": app, "cpu": cpu, "mem": mem, "since": self.now if since is None else since}

    def minutes(self, n: int, cpu: int = 0):
        """n minutes go by; each container uses `cpu` microseconds in each."""
        for _ in range(n):
            self.now += 60
            for c in self.cs.values():
                if c["cpu"] is not None:
                    c["cpu"] += cpu
            usage.tick(pctl, self.ctx)

    def request(self, host="shop.example.org", at=None, size=100, status=200):
        with self.log.open("a") as f:
            f.write(json.dumps({"logger": "http.log.access", "ts": self.now if at is None else at, "duration": 0.1, "status": status, "size": size, "request": {"host": host, "method": "GET", "uri": "/"}, "resp_headers": {"X-Paas-Release": ["a" * 64]}}) + "\n")

    def hours(self) -> dict:
        return dict(usage.hours(self.ctx, "", "9999"))

    def configure(self, **kw):
        return usage.configure(pctl, self.ctx, argparse.Namespace(**{"on": False, "off": False, "url": None, "new_secret": False, **kw}), "test")


class Counting(Base):
    def test_an_hour_of_one_app(self):
        self.size["shop/production"] = 3 * GIB
        self.run_("c1", cpu=7_000_000, since=self.now - 9000)
        usage.tick(pctl, self.ctx)                                 # turned on: what it used before is not counted
        for _ in range(5):
            self.request()
        self.request("EU.shop.example.org", size=900)
        self.request("scanner.example.org")
        self.minutes(65, cpu=30_000_000)
        rows = self.hours()
        self.assertEqual(list(rows), ["2026-12-30T12:00:00Z"])
        r, = rows["2026-12-30T12:00:00Z"]
        self.assertEqual((r["app"], r["env"], r["org"], r["minutes"], r["requests"], r["response_bytes"]), ("shop", "production", None, 59, 6, 1400))
        self.assertAlmostEqual(r["cpu_seconds"], 59 * 30, delta=31)
        self.assertAlmostEqual(r["memory_gib_hours"], 59 / 60, delta=0.02)
        self.assertAlmostEqual(r["storage_gib_hours"], 3 * 59 / 60, delta=0.1)

    def test_nothing_is_lost_or_counted_twice_over_many_hours(self):
        """Every microsecond that the kernel counted is in one hour, and in one only."""
        self.run_("c1", since=self.now - 100)
        usage.tick(pctl, self.ctx)
        sent = 0
        for i in range(300):
            if i % 7 == 0:
                self.request(at=self.now + 5, size=11)
                sent += 1
            self.minutes(1, cpu=1_234_567)
        self.minutes(65)
        got = [r for rows in self.hours().values() for r in rows]
        self.assertAlmostEqual(sum(r["cpu_seconds"] for r in got), 300 * 1.234567, places=2)
        self.assertEqual((sum(r["requests"] for r in got), sum(r["response_bytes"] for r in got)), (sent, sent * 11))

    def test_a_container_that_comes_goes_or_starts_again(self):
        self.run_("c1", since=self.now - 100)
        usage.tick(pctl, self.ctx)
        self.minutes(1, cpu=10_000_000)
        self.run_("c2", cpu=4_000_000, since=self.now + 30)         # the next release: all it used is since the last look
        del self.cs["c1"]
        self.minutes(1)
        self.cs["c2"]["cpu"] = 1_000_000                           # started again: the kernel counts from nothing
        self.minutes(1)
        self.run_("old", cpu=500_000_000, since=self.now - 86400)  # one that ran long before somebody saw it
        self.minutes(1)
        self.minutes(60)
        self.assertAlmostEqual(self.hours()["2026-12-30T12:00:00Z"][0]["cpu_seconds"], 10 + 4 + 1, places=3)

    def test_what_nobody_looked_at_is_not_guessed(self):
        self.run_("c1", since=self.now - 100)
        usage.tick(pctl, self.ctx)
        self.minutes(5, cpu=1_000_000)
        self.now += 1500                                           # the server slept, or the timer did
        self.cs["c1"]["cpu"] += 40_000_000
        self.minutes(20)
        self.minutes(15)
        r, = self.hours()["2026-12-30T12:00:00Z"]
        self.assertEqual(r["minutes"], 34 - 1, "25 minutes without a look are no minutes of memory")
        self.assertAlmostEqual(r["memory_gib_hours"], r["minutes"] / 60, delta=0.02)
        self.assertAlmostEqual(r["cpu_seconds"], 45, places=3, msg="the kernel went on counting: that is known")

    def test_docker_that_does_not_answer(self):
        self.run_("c1", since=self.now - 100)
        usage.tick(pctl, self.ctx)
        self.minutes(5, cpu=1_000_000)
        self.docker = False
        self.request()
        self.minutes(10, cpu=1_000_000)
        self.docker = True
        self.minutes(50)
        r, = self.hours()["2026-12-30T12:00:00Z"]
        self.assertEqual((r["minutes"], r["cpu_seconds"], r["requests"]), (48, 15.0, 1))

    def test_files_that_the_kernel_keeps_in_memory_are_not_billed(self):
        """An app that read 10 GB of files once "held" what nobody else needed just then; `docker stats` leaves it out as well."""
        at = self.ctx.state / "cg" / "c1"
        at.mkdir(parents=True)
        for said, held in (("anon 100\ninactive_file 400\nactive_file 7\n", 600), ("anon 100\n", 1000), ("inactive_file 4000\n", 0), ("not what is written there", 1000)):
            (at / "memory.stat").write_text(said)
            with mock.patch.object(usage, "CGROUPS", ("/nowhere/{}", str(at.parent) + "/{}")), mock.patch.object(pctl, "cgroup_memory", lambda c: 1000):
                self.assertEqual(usage._held(pctl, "c1"), held, said)
        with mock.patch.object(pctl, "cgroup_memory", lambda c: None):
            self.assertEqual(usage._held(pctl, "gone"), 0)

    def test_a_figure_that_is_missing_for_a_moment(self):
        self.run_("c1", since=self.now - 100)
        usage.tick(pctl, self.ctx)
        self.minutes(1, cpu=2_000_000)
        was, self.cs["c1"]["cpu"] = self.cs["c1"]["cpu"], None
        self.minutes(1)
        self.cs["c1"]["cpu"] = was + 3_000_000
        self.minutes(60)
        self.assertAlmostEqual(self.hours()["2026-12-30T12:00:00Z"][0]["cpu_seconds"], 5, places=3)

    def test_storage_nobody_could_measure_is_unknown_and_not_nothing(self):
        self.size["shop/production"] = None
        self.run_("c1")
        usage.tick(pctl, self.ctx)
        self.minutes(62)
        self.assertIsNone(self.hours()["2026-12-30T12:00:00Z"][0]["storage_gib_hours"])
        self.size["shop/production"] = GIB
        self.now += usage.SIZE_EVERY
        self.minutes(125)
        self.assertAlmostEqual(list(self.hours().values())[-1][0]["storage_gib_hours"], 1, delta=0.05)

    def test_one_environment_is_measured_at_a_time(self):
        asked = []
        for i in range(4):
            self.run_(f"c{i}", app=f"a{i}")
        with mock.patch.object(usage, "_measured", lambda p, ctx, key: asked.append(key) or 5):
            usage.tick(pctl, self.ctx)
            self.assertEqual(len(asked), 1)
            self.minutes(10)
        self.assertEqual(sorted(asked), [f"a{i}/production" for i in range(4)], "each once a day")

    def test_whose_it_is_and_who_pays_when_the_hour_ends(self):
        orgs.make(self.db, "acme", "Acme GmbH", "cus_9")
        orgs.set_apps(self.db, "acme", ["shop"])
        self.run_("c1")
        self.run_("c2", app="blog")
        self.minutes(63)
        blog, shop = self.hours()["2026-12-30T12:00:00Z"]
        self.assertEqual([(r["app"], r["org"], r["customer"]) for r in (blog, shop)], [("blog", None, None), ("shop", "acme", "cus_9")])
        orgs.remove(self.db, "acme")
        self.minutes(60)
        self.assertEqual([r["org"] for r in self.hours()["2026-12-30T13:00:00Z"]], [None, None])
        self.assertEqual(self.hours()["2026-12-30T12:00:00Z"][1]["org"], "acme", "an hour that is over stays as it was")

    def test_a_clock_that_is_set_back_opens_no_hour_again(self):
        self.run_("c1", since=self.now - 100)
        usage.tick(pctl, self.ctx)
        self.minutes(63, cpu=1_000_000)
        was = json.dumps(self.hours())
        self.now -= 3000
        self.minutes(3, cpu=1_000_000)
        self.assertEqual(json.dumps(self.hours()), was)
        self.minutes(120, cpu=1_000_000)
        got = self.hours()
        self.assertEqual(json.dumps({"2026-12-30T12:00:00Z": got["2026-12-30T12:00:00Z"]}), was)
        self.assertGreaterEqual(sum(r["cpu_seconds"] for rows in got.values() for r in rows), 63 + 3 + 60, "what was used after it is in the next hour")

    def test_a_clock_that_is_far_ahead_writes_nothing(self):
        self.run_("c1", since=self.now - 100)
        usage.tick(pctl, self.ctx)
        self.minutes(2, cpu=1_000_000)
        with mock.patch.object(clock, "doubt", lambda p, ctx: "a year ahead"):
            self.now += 366 * 86400
            self.minutes(200)
            self.now -= 366 * 86400 + 200 * 60
        self.minutes(62, cpu=1_000_000)
        self.assertEqual(list(self.hours()), ["2026-12-30T12:00:00Z"])

    def test_a_power_cut_between_the_two_writes(self):
        """The line is written, and the record that says so is not: the hour is written again, and it is one."""
        self.run_("c1", since=self.now - 100)
        usage.tick(pctl, self.ctx)
        self.minutes(60, cpu=1_000_000)
        real, n = pctl.write_atomic, []

        def cut(path, *a, **kw):
            n.append(path)
            if len([x for x in n if x.name == "open.json"]) == 2:
                raise SystemExit("the power is gone")
            return real(path, *a, **kw)
        with mock.patch.object(pctl, "write_atomic", cut), self.assertRaises(SystemExit):
            self.minutes(1, cpu=1_000_000)
        f = self.ctx.state / "usage/2026-12.jsonl"
        self.assertEqual(len(f.read_text().splitlines()), 1)
        was = json.dumps(self.hours())
        self.minutes(1, cpu=1_000_000)
        self.assertEqual(len(f.read_text().splitlines()), 2)
        self.assertEqual(json.dumps(self.hours()), was)
        self.minutes(60, cpu=1_000_000)
        self.assertAlmostEqual(sum(r["cpu_seconds"] for rows in self.hours().values() for r in rows), 119, delta=1.1)

    def test_a_record_that_cannot_be_read_is_set_aside(self):
        self.run_("c1", since=self.now - 100)
        usage.tick(pctl, self.ctx)
        f = self.ctx.state / "usage/open.json"
        f.write_text('{"hours": 3')
        self.minutes(1, cpu=1_000_000)
        self.assertEqual(json.loads(f.read_text())["cpu"], {"c1": 1_000_000})
        self.assertTrue([x for x in f.parent.iterdir() if x.name.startswith("open.json.") and x.name != "open.json.lock"], "what was there is kept")

    def test_a_day_without_a_look_counts_the_last_day_of_requests(self):
        self.run_("c1", since=self.now - 100)
        usage.tick(pctl, self.ctx)
        self.request(at=self.now + 100)
        self.request(at=self.now + 40 * 3600)
        self.now += 41 * 3600
        self.minutes(65)
        self.assertEqual(sum(r["requests"] for rows in self.hours().values() for r in rows), 1)

    def test_old_months_go(self):
        self.run_("c1")
        d = self.ctx.state / "usage"
        usage.tick(pctl, self.ctx)
        for m in ("2025-09", "2025-10", "2025-11", "2026-11"):
            (d / f"{m}.jsonl").write_text("")
        self.minutes(63)
        self.assertEqual(sorted(x.name for x in d.glob("*.jsonl")), ["2025-10.jsonl", "2025-11.jsonl", "2026-11.jsonl", "2026-12.jsonl"])

    def test_what_is_measured_of_an_environment(self):
        said = []

        def run(cmd, **kw):
            said.append(cmd)
            return types.SimpleNamespace(stdout="/v/a\n/v/b\n" if cmd[0] == "docker" else "100\t/v/a\n4096\ttotal\n", returncode=0)
        self.doCleanups_measured = None
        with mock.patch.object(pctl, "run", run), mock.patch("removal.volumes", lambda p, a, e: ["shop_data"]), \
                mock.patch("services.all_services", lambda ctx: [{"name": "pg"}, {"name": "shared"}]), \
                mock.patch("services.bound_apps", lambda ctx, n, p: ["shop/production"] if n == "pg" else ["shop/production", "blog/production"]), \
                mock.patch("services.volumes_of", lambda p, n: [f"svc-{n}"]):
            self.assertEqual(REAL_MEASURED(pctl, self.ctx, "shop/production"), 4096)
        self.assertEqual(said[0][-2:], ["shop_data", "svc-pg"], "a database that others use too is nobody's alone")
        self.assertIn("timeout", said[1])


REAL_MEASURED = usage._measured


class Reading(Base):
    def setUp(self):
        super().setUp()
        d = self.ctx.state / "usage"
        d.mkdir()
        row = lambda app, org, cpu, sto=None: {"app": app, "env": "production", "org": org, "customer": org and "cus", "minutes": 60, "cpu_seconds": cpu, "memory_gib_hours": 0.5, "storage_gib_hours": sto,  # noqa: E731
                                              "requests": 10, "response_bytes": 1000}
        (d / "2026-11.jsonl").write_text(json.dumps({"hour": "2026-11-30T23:00:00Z", "rows": [row("shop", "acme", 1)]}) + "\n")
        (d / "2026-12.jsonl").write_text("".join(json.dumps(x) + "\n" for x in (
            {"hour": "2026-12-01T00:00:00Z", "rows": [row("shop", "acme", 2, 1.5), row("blog", None, 4)]},
            {"hour": "2026-12-01T01:00:00Z", "rows": [row("shop", "acme", 90)]}, {"hour": "2026-12-01T01:00:00Z", "rows": [row("shop", "acme", 8, 0.5)]},
            {"hour": "2026-12-02T00:00:00Z", "rows": [row("shop", None, 16)]})) + '{"hour": "torn')

    def test_sums(self):
        got = usage.asked(pctl, self.ctx, {}, None)
        self.assertEqual((got["from"], got["to"], got["counted_to"]), ("2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z", "2026-12-02T01:00:00Z"))
        self.assertEqual([(r["app"], r["org"], r["cpu_seconds"], r["storage_gib_hours"], r["requests"]) for r in got["rows"]],
                         [("blog", None, 4, None, 10), ("shop", None, 16, None, 10), ("shop", "acme", 10, 2.0, 20)], "an app that changed hands is in two rows")
        self.assertEqual([r["period"] for r in usage.asked(pctl, self.ctx, {"by": "day", "org": "acme"}, None)["rows"]], ["2026-12-01"])
        self.assertEqual([r["cpu_seconds"] for r in usage.asked(pctl, self.ctx, {"since": "2026-11-30", "until": "2026-12-01T01:00", "by": "hour"}, None)["rows"]], [1, 4, 2])

    def test_who_is_limited_sees_those_apps_and_not_who_pays(self):
        got = usage.asked(pctl, self.ctx, {}, {"blog": "read"})
        self.assertEqual([r["app"] for r in got["rows"]], ["blog"])
        self.assertNotIn("customer", json.dumps(got))
        self.assertNotIn("address", got)
        self.assertEqual(usage.asked(pctl, self.ctx, {}, {"": "none"})["rows"], [])

    def test_words_that_are_no_time(self):
        for q in ({"month": "2026-13"}, {"month": "../../etc"}, {"since": "soon"}, {"month": "2026-12", "since": "2026-12-01"}, {"by": "week"}, {"month": "0001-01"}):
            with self.assertRaises(usage.UsageError, msg=q):
                usage.asked(pctl, self.ctx, q, None)

    def test_a_sheet_does_not_run_what_a_name_says(self):
        got = usage.asked(pctl, self.ctx, {}, None)
        got["rows"][0]["customer"] = '=HYPERLINK("http://x")'
        text = usage.as_csv(got)
        self.assertIn("'=HYPERLINK", text)
        self.assertEqual(text.splitlines()[0], "period,org,customer,app,env,minutes,cpu_seconds,memory_gib_hours,storage_gib_hours,requests,response_bytes")

    def test_words_for_a_person(self):
        text = usage.human(usage.asked(pctl, self.ctx, {}, None))
        self.assertIn("counted to 2026-12-02T01:00:00Z (UTC)", text)
        self.assertRegex(text, r"2026-12  acme +shop/production +2\.00 ")
        self.assertEqual(usage.human({"rows": []}), "nothing was counted in that time")


class Sending(Base):
    def setUp(self):
        super().setUp()
        self.run_("c1", since=self.now - 100)
        usage.tick(pctl, self.ctx)

    def on(self) -> str:
        return self.configure(url=self.to.url)["secret"]

    def go(self, n: int = 1):
        for _ in range(n):
            self.minutes(1, cpu=1_000_000)
            usage.send(pctl, self.ctx)

    def test_a_finished_hour_goes_out_once_and_signed(self):
        orgs.make(self.db, "acme", "Acme GmbH", "cus_9")
        orgs.set_apps(self.db, "acme", ["shop"])
        secret = self.on()
        self.assertRegex(secret, r"^whsec_[A-Za-z0-9+/]{43}=$")
        self.go(130)
        me = json.loads((self.conf.parent / "keys/usage-secret").read_text())["server"]
        self.assertRegex(me, "^[0-9a-f]{12}$")
        self.assertEqual([e["id"] for e in self.to.got], [f"{me}/2026-12-30T12:00:00Z/shop/production", f"{me}/2026-12-30T13:00:00Z/shop/production"])
        self.assertEqual({e["source"] for e in self.to.got}, {"/patuvra/box-one"})
        e = self.to.got[1]
        self.assertEqual((e["specversion"], e["type"], e["subject"], e["time"], e["datacontenttype"]), ("1.0", "patuvra.usage.hour", "cus_9", "2026-12-30T14:00:00Z", "application/json"))
        self.assertEqual((e["data"]["from"], e["data"]["to"], e["data"]["organization"], e["data"]["cpu_seconds"]), ("2026-12-30T13:00:00Z", "2026-12-30T14:00:00Z", "acme", 60.0))
        for h, b in zip(self.to.heads, self.to.bodies, strict=True):
            self.assertTrue(signed(secret, h, b))
            self.assertFalse(signed(secret, h, b + b" "))
            self.assertEqual(h["Content-type"], "application/cloudevents-batch+json; charset=utf-8")
            self.assertEqual(h["User-agent"], "patuvra-usage")
        self.assertEqual(oct((self.conf.parent / "keys/usage-secret").stat().st_mode & 0o777), "0o600")
        self.assertNotIn(secret[6:], json.dumps(self.told) + self.conf.read_text())

    def test_it_is_sent_until_it_is_taken_and_nothing_is_left_out(self):
        self.on()
        self.to.answers = [500, 503, 400, 401, 302]
        self.go(60 * 12)
        self.assertEqual([e["id"].split("/")[1][11:13] for e in self.to.got], [f"{h:02}" for h in range(12, 23)], "each hour once, in order")
        self.assertEqual(len({h["Webhook-id"] for h in self.to.heads[:6]}), 1, "the same message keeps its id")
        self.assertEqual([r["app"] for r in self.hours()["2026-12-30T12:00:00Z"]], ["shop"])

    def test_the_owner_is_told_when_nobody_takes_it(self):
        self.on()
        self.to.answers = [500] * 99
        self.go(62 + 30)
        self.assertEqual(usage.findings(pctl, self.ctx), [], "half an hour is no reason")
        self.go(60)
        f, = usage.findings(pctl, self.ctx)
        self.assertEqual((f["severity"], f["title"]), ("high", "Your billing does not take what the apps used"))
        self.assertIn("500", f["observations"][0])
        self.assertLess(len(self.to.heads), 9, "with growing pauses")
        self.assertIn("NOT TAKEN since", usage.said(usage.status(pctl, self.ctx)))
        self.to.answers = []
        self.go(61)
        self.assertEqual(usage.findings(pctl, self.ctx), [])
        self.assertEqual(len(self.to.got), 3)

    def test_a_new_secret_signs_beside_the_old_one_for_a_day(self):
        old = self.on()
        self.go(62)
        mark = usage.signing(pctl, self.now)[0]
        new = self.configure(new_secret=True)["secret"]
        self.assertEqual(usage.signing(pctl, self.now)[0], mark, "the ids begin with it: another one, and what was billed is billed again")
        self.assertNotEqual(old, new)
        self.go(60)
        self.assertTrue(signed(old, self.to.heads[-1], self.to.bodies[-1]) and signed(new, self.to.heads[-1], self.to.bodies[-1]))
        self.now += usage.OVERLAP
        self.go(62)
        self.assertTrue(signed(new, self.to.heads[-1], self.to.bodies[-1]))
        self.assertFalse(signed(old, self.to.heads[-1], self.to.bodies[-1]))

    def test_once_more_from_a_day_on(self):
        self.on()
        self.go(60 * 4)
        self.assertEqual(len(self.to.got), 3)
        ids = [e["id"] for e in self.to.got]
        self.assertEqual(usage.resend(pctl, self.ctx, "2026-12-30T13:00"), {"from": "2026-12-30T13:00:00Z", "hours": 2})
        self.go(2)
        self.assertEqual([e["id"] for e in self.to.got[:5]], [*ids, *ids[1:]], "whoever counts by the id counts them once")

    def test_what_is_asked_for_again_while_an_hour_is_on_its_way_is_sent(self):
        self.on()
        self.go(60 * 4)
        real, asked = usage._post, []

        def post(*a, **kw):
            if not asked:                                                      # the receiver's owner repaired it, and asks from another terminal
                asked.append(usage.resend(pctl, self.ctx, "2026-12-30T13:00"))
            return real(*a, **kw)
        with mock.patch.object(usage, "_post", post):
            self.go(61)
        self.go(3)
        ids = [e["id"].split("/")[1][11:13] for e in self.to.got]
        self.assertEqual(ids, ["12", "13", "14", "15", "13", "14", "15", "16"])

    def test_a_new_address_gets_what_comes_from_now_on(self):
        self.go(60 * 3)
        self.on()
        self.go(62)
        self.assertEqual([e["id"].split("/")[1] for e in self.to.got], ["2026-12-30T15:00:00Z"])

    def test_many_environments_are_several_messages_of_one_hour(self):
        self.on()
        for i in range(usage.EVENTS + 20):
            self.run_(f"x{i}", app=f"app{i:03}")
        self.to.answers = [202, 500]
        self.go(66)
        self.assertEqual([len(json.loads(b)) for b in self.to.bodies], [100, 21, 100, 21])
        self.assertEqual(len({e["id"] for e in self.to.got}), 121)
        self.assertEqual(self.to.heads[0]["Webhook-id"], self.to.heads[2]["Webhook-id"], "taken already: the receiver knows it by its id")

    def test_the_test(self):
        with self.assertRaises(usage.UsageError):
            usage.test(pctl, self.ctx)
        secret = self.on()
        self.assertEqual(usage.test(pctl, self.ctx), {"ok": True, "error": None})
        self.assertEqual(self.to.got[0]["type"], "patuvra.usage.test")
        self.assertTrue(signed(secret, self.to.heads[0], self.to.bodies[0]))
        self.to.answers = [403]
        self.assertEqual(usage.test(pctl, self.ctx)["error"][:3], "403")

    def test_without_its_secret_nothing_goes_out(self):
        self.on()
        (self.conf.parent / "keys/usage-secret").unlink()
        self.go(63)
        self.assertEqual(self.to.heads, [])
        self.assertIn("pctl usage --new-secret", usage.status(pctl, self.ctx)["failing"]["why"])

    def test_settings(self):
        for bad in ("ftp://x", "http://billing.example.org/x", "nonsense"):
            with self.assertRaises(usage.UsageError, msg=bad):
                self.configure(url=bad)
        self.on()
        self.assertIn('usage = true', self.conf.read_text())
        self.assertIn(f'usage_url = "{self.to.url}"', self.conf.read_text())
        self.configure(url="none")
        self.assertEqual((self.ctx.p["usage"], self.ctx.p["usage_url"]), (True, ""))
        with self.assertRaises(usage.UsageError):
            self.configure(new_secret=True)
        self.go(62)
        self.configure(off=True)
        self.assertFalse(usage.on(self.ctx.p))
        self.assertEqual(len(self.hours()), 1, "what was counted stays")
        self.assertEqual([k for k, _ in self.told], ["usage.configured"] * 3)

    def test_the_minutes_run_does_both_and_only_when_it_is_on(self):
        import cmd_platform
        src = Path(cmd_platform.__file__).read_text()
        self.assertIn('if ctx.p.get("usage") is True:', src)
        self.ctx.p["usage"] = False
        usage.send(pctl, self.ctx)
        self.assertEqual(self.to.heads, [])


if __name__ == "__main__":
    os.umask(0o022)
    unittest.main()
