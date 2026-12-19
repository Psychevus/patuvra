"""Unit tests for pctl pure logic. Run: python3 -m unittest discover -s tests/unit -v"""
import importlib.util
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import samples  # noqa: E402

DIGEST = "127.0.0.1:5000/testapp@sha256:" + "a" * 64


def good_compose():
    return {
        "services": {"web": {
            "image": DIGEST, "user": "10001:10001",
            "healthcheck": {"test": ["CMD", "true"]},
            "networks": {"default": None},
            "volumes": [{"type": "volume", "source": "data", "target": "/data"}],
        }},
        "networks": {"default": {}},
        "volumes": {"data": {}},
    }


PAAS = {"name": "hello", "route_service": "web", "port": 8080, "health_path": "/healthz",
        "env": {"production": {"hosts": ["hello.poc.test"]}}, "defaults": {}}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        conf = Path(self.tmp.name) / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.tmp.name}/state"\nrun_dir = "{self.tmp.name}/run"\n'
                        f'memory_budget = "1g"\ndomain = "poc.test"\n'
                        '[policy]\nallowed_registries = ["127.0.0.1:5000/"]\nmax_memory = "512m"\n')
        os.environ["PAAS_DOCKER_DAEMON_JSON"] = str(Path(self.tmp.name) / "nodaemon.json")
        self.ctx = pctl.Ctx(conf)

    def tearDown(self):
        self.tmp.cleanup()

    def envc(self, **kw):
        return {**pctl.env_config(self.ctx, PAAS, "production"), **kw}


class TestDesiredStateFailure(Base):
    """An invalid compose file never reaches deploy(): it must still be recorded, once per commit, and shown."""
    def events(self):
        f = self.ctx.state / "events.jsonl"
        return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []

    def test_recorded_once_per_commit_and_reported_until_readable(self):
        err = ValueError('yaml: mapping key "OTEL_SERVICE_NAME" already defined at line 13')
        for _ in range(3):                                   # the timer retries; one event, not three
            pctl.desired_state_failed(self.ctx, "shop", "staging", "a" * 40, err)
        pctl.desired_state_failed(self.ctx, "shop", "staging", "b" * 40, err)
        ev = [e for e in self.events() if e["event"] == "deploy.failed"]
        self.assertEqual([(e["stage"], e["commit"]) for e in ev], [("desired-state", "a" * 12), ("desired-state", "b" * 12)])
        mark = self.ctx.env_dir("shop", "staging") / "desired-state-failed"
        info = json.loads(mark.read_text().split("\n", 1)[1])
        self.assertIn("already defined", info["error"])
        import intel
        story = intel.stories(ev[-1:]) if hasattr(intel, "stories") else None
        if story:
            self.assertIn("Could not read the desired state", json.dumps(story))
        mark.unlink()                                       # what reconcile does once build_spec succeeds
        self.assertFalse(list((self.ctx.state / "apps").glob("*/*/desired-state-failed")))


class TestUtils(unittest.TestCase):
    def test_long_errors_keep_their_end_cut_at_a_word(self):
        self.assertEqual(pctl.tail_text("  short  ", 50), "short")
        err = "Error response from daemon: Get \"http://127.0.0.1:5000/v2/\": dial tcp 127.0.0.1:5000: connect: refused"
        out = pctl.tail_text(err, 60)
        self.assertTrue(out.startswith("… "), out)
        self.assertLessEqual(len(out), 60)
        self.assertTrue(out.endswith("connect: refused"))
        self.assertIn(out[2:].split()[0], err.split())                        # starts with a whole word
        self.assertEqual(pctl.tail_text("x" * 100, 20), "… " + "x" * 18)       # no space to cut at: plain tail

    def test_parse_size(self):
        self.assertEqual(pctl.parse_size("128m"), 128 * 1024**2)
        self.assertEqual(pctl.parse_size("1g"), 1024**3)
        self.assertEqual(pctl.parse_size("1.5G"), int(1.5 * 1024**3))
        self.assertEqual(pctl.parse_size(4096), 4096)
        with self.assertRaises(pctl.PctlError):
            pctl.parse_size("lots")

    def test_dotenv(self):
        d = pctl.parse_dotenv(b'# c\nA=1\nB="two words"\n\nC=x=y\n')
        self.assertEqual(d, {"A": "1", "B": "two words", "C": "x=y"})
        with self.assertRaises(pctl.PctlError):
            pctl.parse_dotenv(b"lower=1\n")
        with self.assertRaises(pctl.PctlError):
            pctl.parse_dotenv(b"NOEQUALS\n")

    def test_redact_patterns_and_known(self):
        pctl._KNOWN_SECRETS.add("CANARY-123456")
        text = "tok ghp_" + "x" * 30 + " db postgres://u:pw123@h/db and CANARY-123456"
        out = pctl.redact(text)
        self.assertNotIn("ghp_", out)
        self.assertNotIn("pw123", out)
        self.assertNotIn("CANARY-123456", out)
        self.assertIn("postgres://u:[REDACTED]@h/db", out)

    def test_age_recipient_regex(self):
        self.assertTrue(pctl.AGE_RECIPIENT_RE.match("age1" + "q" * 58))
        self.assertFalse(pctl.AGE_RECIPIENT_RE.match("age1plugin1../../bin/sh"))
        self.assertFalse(pctl.AGE_RECIPIENT_RE.match("age1" + "b" * 58))  # 'b' not in bech32

    def test_loopback(self):
        for a in ("127.0.0.1", "[::1]", "127.0.0.53%lo"):
            self.assertTrue(pctl.is_loopback(a))
        for a in ("0.0.0.0", "*", "[::]", "10.0.2.15"):
            self.assertFalse(pctl.is_loopback(a))

    def test_forecast(self):
        pts = [(i * 3600.0, 100 + i * 10) for i in range(48)]
        days = samples.linear_forecast(pts, 100 + 47 * 10 + 240)
        self.assertAlmostEqual(days, 1.0, places=3)
        self.assertIsNone(samples.linear_forecast([(i, 5) for i in range(20)], 10))
        self.assertIsNone(samples.linear_forecast(pts[:5], 1000))

    def test_healthcheck_cost_names_the_interpreter_it_starts(self):
        def hc(test, every=15):
            return pctl.healthcheck_cost({"Config": {"Healthcheck": {"Test": test, "Interval": every * 10**9}}})
        self.assertEqual(hc(["CMD", "python", "-c", "import urllib.request"]), {"interpreter": "python", "every_s": 15})
        self.assertEqual(hc(["CMD-SHELL", 'node -e "fetch(1)"'])["interpreter"], "node")
        self.assertEqual(hc(["CMD", "/usr/local/bin/python3.12", "h.py"], 30), {"interpreter": "python", "every_s": 30})
        self.assertIsNone(hc(["CMD", "wget", "-q", "--spider", "http://127.0.0.1/"])["interpreter"])
        self.assertIsNone(hc(["CMD", "pythonic-probe"])["interpreter"], "a word that only starts with python")
        self.assertIsNone(hc(["NONE"]))
        self.assertIsNone(pctl.healthcheck_cost({"Config": {}}))

    def test_throttle_finding_needs_a_quarter_hour_and_names_an_interpreter_healthcheck(self):
        import sqlite3
        now = 100_000.0

        def db(stalled_pct, minutes=60):
            m = sqlite3.connect(":memory:")
            self.addCleanup(m.close)
            m.execute("CREATE TABLE samples (ts REAL, scope TEXT, key TEXT, value REAL)")
            for i in range(minutes + 1):
                t = now - 60 * (minutes - i) + 1           # inside the window (the query is ts > now - 3600)
                m.executemany("INSERT INTO samples VALUES (?,?,?,?)", [
                    (t, "shop/production", "cpu_periods", 300 * i), (t, "shop/production", "cpu_throttled", 100 * i),
                    (t, "shop/production", "cpu_throttled_usec", stalled_pct / 100 * 60e6 * i)])
            return m

        def app(interp):
            return [{"app": "shop", "env": "production", "containers": [{
                "cpu": {"limit_cpus": 0.25}, "healthcheck": {"interpreter": interp, "every_s": 15}}]}]

        self.assertEqual(samples.throttle_findings(db(4.7), app("python"), now), [], "the idle 0.25-CPU baseline is below 5 %")
        self.assertEqual(samples.throttle_findings(db(8, minutes=10), app("python"), now), [], "needs 15 minutes of samples")
        [f] = samples.throttle_findings(db(6), app("python"), now)
        self.assertEqual(f["severity"], "low")
        self.assertIn("stalled 6 % of the last 60 min", f["title"])
        self.assertTrue(any("healthcheck starts python every 15 s" in o for o in f["observations"]), f["observations"])
        self.assertIn("healthcheck that starts no interpreter", f["actions"][0]["command"])
        [g] = samples.throttle_findings(db(12), app(None), now)
        self.assertEqual(g["severity"], "medium")
        self.assertFalse(any("healthcheck" in o for o in g["observations"]), "no interpreter, no blame on the healthcheck")
        self.assertIn("limit 0.25 CPU", g["observations"][0])

    def test_throttle_window_sums_deltas_and_survives_restarts(self):
        rows = []
        for i in range(61):                     # one sample a minute; 600 busy periods a minute, 40 % throttled
            rows += [(1000 + 60 * i, "cpu_periods", 600 * i), (1000 + 60 * i, "cpu_throttled", 240 * i),
                     (1000 + 60 * i, "cpu_throttled_usec", 4_000_000 * i)]          # 4 s stalled per minute
        w = samples.throttle_window(rows, 3600, 1000 + 3600)
        self.assertEqual((w["periods"], w["throttled"], w["pct"], w["stalled_pct"]), (36000, 14400, 40.0, 6.7))
        restarted = [r for r in rows if r[0] <= 1000 + 1800] + \
                    [(1000 + 1860, "cpu_periods", 600), (1000 + 1860, "cpu_throttled", 0)]   # counters reset
        w = samples.throttle_window(restarted, 3600, 1000 + 1860)
        self.assertEqual(w["periods"], 600 * 30 + 600)
        self.assertIsNone(samples.throttle_window(rows[:2], 3600, 1060), "one sample is not a rate")

    def test_robust_forecast_ignores_bursts_and_short_history(self):
        h = 3600.0
        # one hour of samples with a 4 GiB spike (a test VM): never a forecast
        burst = [(i * 120.0, 1.2e9 + (4e9 if 10 < i < 25 else 0)) for i in range(30)]
        self.assertEqual(samples.robust_forecast(burst, 10e9)["status"], "collecting")
        # 4 days flat with a 6 h spike in the middle: stable, not growing
        flat = [(i * h / 4, 2e9 + (3e9 if 200 < i < 224 else 0)) for i in range(4 * 24 * 4)]
        self.assertEqual(samples.robust_forecast(flat, 10e9)["status"], "stable")
        # steady growth of 1 GB/day over 6 days: growing, high confidence, ~(10-8)/1 = 2 days left
        grow = [(i * h, 2e9 + i * 1e9 / 24) for i in range(6 * 24)]
        f = samples.robust_forecast(grow, 10e9)
        self.assertEqual((f["status"], f["confidence"]), ("growing", "high"))
        self.assertAlmostEqual(f["days_to_limit"], 2.1, delta=0.2)

    def test_robust_forecast_starts_again_after_a_cleanup(self):
        h = 3600.0
        # 5 days of a migration filling the disk (40 -> 86 GB), a cleanup back to 38 GB, then 30 h flat
        before = [(i * h, 40e9 + i * 46e9 / 120) for i in range(120)]
        after = [((120 + i) * h, 38e9) for i in range(30)]
        self.assertEqual(samples.robust_forecast(before + after, 126e9)["status"], "growing")       # the old reading
        f = samples.robust_forecast(before + after, 126e9, reset_drop=0.1)
        self.assertEqual(f["status"], "collecting")                     # too little history since the cleanup
        self.assertTrue(f["since_cleanup"].endswith("Z"))
        self.assertLess(f["hours_covered"], 30)
        flat = after + [((150 + i) * h, 38e9) for i in range(40)]
        self.assertEqual(samples.robust_forecast(before + flat, 126e9, reset_drop=0.1)["status"], "stable")

    def test_backup_target_classification_never_leaks_credentials(self):
        t = pctl.backup_target
        self.assertEqual(t("rest:http://127.0.0.1:8000/paas")["where"], "this host")
        self.assertEqual(t("/srv/restic")["where"], "this host")
        r2 = t("s3:https://abc123.r2.cloudflarestorage.com/patuvra-backups")
        self.assertEqual((r2["provider"], r2["where"], r2["endpoint"]), ("Cloudflare R2", "off-server", "abc123.r2.cloudflarestorage.com"))
        self.assertTrue(any("bucket lock" in x for x in r2["does_not_protect_against"]))
        rest = t("rest:https://user:s3cr3tpass@backup.example.net:8000/repo")
        self.assertEqual((rest["endpoint"], rest["where"]), ("backup.example.net", "off-server"))
        self.assertNotIn("s3cr3tpass", json.dumps(rest))
        self.assertEqual(t("sftp:user@[::1]:/repo")["where"], "this host")

    def test_preview_expiry(self):
        self.assertTrue(pctl.preview_expired({"expires": "2000-01-01T00:00:00Z"}))
        self.assertFalse(pctl.preview_expired({"expires": "2999-01-01T00:00:00Z"}))
        self.assertFalse(pctl.preview_expired({}))


class TestEvents(Base):
    def test_event_accepts_findings_with_kind_key(self):
        # regression: audit() crashed with "got multiple values for argument 'kind'"
        finding = {"severity": "high", "kind": "public_port", "detail": "rogue 8080/tcp -> 0.0.0.0:9999"}
        self.ctx.event("audit.violation", **finding)
        pctl.log("info", "x", level="override-attempt", msg="y")
        rec = json.loads((Path(self.tmp.name) / "state" / "events.jsonl").read_text().splitlines()[-1])
        self.assertEqual(rec["event"], "audit.violation")
        self.assertEqual(rec["kind"], "public_port")

    def test_push_to_deploy_outcomes_are_mailed_and_routine_events_are_not(self):
        sent = []

        class Resp:
            def close(self):
                pass

        def fake_urlopen(req, timeout=None):
            sent.append((req.get_header("Title"), json.loads(req.data)))
            return Resp()

        self.ctx.p["notify_url"] = "https://alerts.example.test/notify/" + "t" * 40
        real = pctl.urllib.request.urlopen
        pctl.urllib.request.urlopen = fake_urlopen
        try:
            self.ctx.event("autodeploy.deployed", app="hello", env="production", commit="c" * 12,
                           release="r" * 12, subject="Fix the footer")
            self.ctx.event("autodeploy.awaiting_approval", app="hello", env="production", commit="c" * 12,
                           release="r" * 12, subject="Big change", reason="low memory headroom")
            self.ctx.event("deploy.succeeded", app="hello", env="production")
        finally:
            pctl.urllib.request.urlopen = real
        self.assertEqual([t for t, _ in sent], ["paas: autodeploy.deployed", "paas: autodeploy.awaiting_approval"])
        self.assertEqual(sent[0][1]["subject"], "Fix the footer")

    def test_read_events_skips_corrupt_and_non_object_lines(self):
        # regression: dashboard (metrics timer ExecStartPost) crashed on a corrupt events.jsonl line
        self.ctx.event("deploy.started", app="hello", env="production")
        ep = Path(self.tmp.name) / "state" / "events.jsonl"
        with ep.open("a") as f:
            f.write('garbage{\n42\n"text"\n[1]\n')
        self.ctx.event("deploy.finished", app="hello", env="production")
        with ep.open("a") as f:
            f.write('{"event": "torn')
        evs = pctl.read_events(self.ctx, 50)
        self.assertEqual([e["event"] for e in evs], ["deploy.started", "deploy.finished"])

    def test_override_defaults_init(self):
        s = TestRender.spec(self)
        self.assertTrue(pctl.render_override(self.ctx, s)["services"]["web"]["init"])
        s["compose"]["services"]["web"]["init"] = False
        self.assertFalse(pctl.render_override(self.ctx, s)["services"]["web"]["init"])


class TestPolicy(Base):
    def test_good_compose_passes(self):
        self.assertEqual(pctl.check_policy(self.ctx, "hello", PAAS, self.envc(), good_compose()), [])

    def test_violations(self):
        c = good_compose()
        s = c["services"]["web"]
        s.update(image="docker.io/evil:latest", privileged=True, ports=[{"published": "80"}],
                 network_mode="host", cap_add=["SYS_ADMIN"], build={"context": "."},
                 env_file=["x.env"], user="app")
        s["volumes"].append({"type": "bind", "source": "/var/run/docker.sock", "target": "/s"})
        del s["healthcheck"]
        c["networks"]["shared"] = {"external": True}
        v = "\n".join(pctl.check_policy(self.ctx, "hello", PAAS, self.envc(memory="4g"), c))
        for needle in ("pinned by digest", "registry not allowed", "'ports' is not allowed",
                       "'privileged' is not allowed", "'network_mode' is not allowed", "'cap_add' is not allowed",
                       "'build' is not allowed", "'env_file' is not allowed", "numeric non-root uid",
                       "only declared named volumes", "healthcheck", "outside allowed range",
                       "network 'shared': 'external' is not allowed"):
            self.assertIn(needle, v)

    def assertBlocked(self, needle, compose=None, **envkw):
        v = "\n".join(pctl.check_policy(self.ctx, "hello", PAAS, self.envc(**envkw), compose or good_compose()))
        self.assertIn(needle, v)

    def test_review_findings_are_blocked(self):
        def svc(**kw):
            c = good_compose(); c["services"]["web"].update(kw); return c
        self.assertBlocked("'volumes_from' is not allowed", svc(volumes_from=["container:paas-edge-caddy-1"]))
        self.assertBlocked("'security_opt' is not allowed", svc(security_opt=["apparmor=runc"]))
        self.assertBlocked("'ulimits' is not allowed", svc(ulimits={"rtprio": 99}))
        self.assertBlocked("'post_start' is not allowed", svc(post_start=[{"command": "id", "privileged": True}]))
        self.assertBlocked("'sysctls' is not allowed", svc(sysctls={"net.ipv4.ip_forward": 1}))
        self.assertBlocked("label 'paas.managed' is reserved", svc(labels={"paas.managed": "true"}))
        self.assertBlocked("network attachment options", svc(networks={"default": {"aliases": ["x-web-1"]}}))
        self.assertBlocked("uid 0 is reserved", svc(user="0"))
        self.assertBlocked("uid 10100 is reserved", svc(user="10100:10100"))
        c = good_compose(); c["volumes"]["data"] = {"driver_opts": {"type": "none", "o": "bind", "device": "/"}}
        self.assertBlocked("plain named volumes only", c)
        c = good_compose(); c["include"] = ["../other/compose.yaml"]
        self.assertBlocked("top-level 'include' is not allowed", c)
        self.assertBlocked("outside allowed range", memory="0m")
        self.assertBlocked("cpus=0 outside allowed range", cpus=0)
        self.assertBlocked("pids=0 outside allowed range", pids=0)
        self.assertBlocked("wait_timeout=9999 outside allowed range", wait_timeout=9999)
        self.assertBlocked("outside the allowed domains", hosts=["login.bank.com"])
        self.assertBlocked("reserved name", hosts=["pr-1--shop.poc.test"])
        self.assertBlocked("reserved name", hosts=["ops.poc.test"])
        c = good_compose(); c["services"]["web"]["healthcheck"]["interval"] = "2s"
        self.assertBlocked("healthcheck interval 2s < 5s", c)
        self.assertEqual(pctl.duration_seconds("1m30s"), 90.0)
        self.assertEqual(pctl.duration_seconds("500ms"), 0.5)
        self.assertBlocked("secrets file must be named", secrets="../hello/secrets.production.env.age", _env="production")

    def test_names_and_paths(self):
        for good in (("hello", "production"), ("my-shop", "staging"), ("hello", "pr-12")):
            pctl.validate_target(*good)
        for bad in (("Hello", "production"), ("hello", "shop-production"), ("hello", "../../x"), ("a.b", "prod")):
            with self.assertRaises(pctl.PctlError):
                pctl.validate_target(*bad)
        # names that used to collide are now distinct
        self.assertNotEqual(pctl.vol_name("my", "shop", "production-data"), pctl.vol_name("my-shop", "production", "data"))
        root = Path(self.tmp.name)
        with self.assertRaises(pctl.PctlError):
            pctl.under(root, root / ".." / "etc")
        self.assertEqual(pctl.under(root, root / "a" / "b"), (root / "a" / "b").resolve())


class TestRender(Base):
    def spec(self, secrets=False):
        s = {"app": "hello", "env": "production", "release": "0123456789abcdef", "project": "hello-production-01234567",
             "compose": good_compose(), "env_config": self.envc(),
             "meta": {"route_service": "web", "port": 8080, "health_path": "/healthz", "backup_volumes": ["data"]},
             "secrets_sha256": None, "violations": []}
        if secrets:
            s["_secret_keys"] = ["API_TOKEN"]
        return s

    def test_stop_grace_and_release_identity(self):
        s = self.spec()
        o = pctl.render_override(self.ctx, s)["services"]["web"]
        self.assertEqual(o["stop_grace_period"], "10s")                          # default unchanged
        legacy = dict(zip(pctl.LEGACY_APP_ENV, (s["release"], "hello", "production")))     # aliases until 1.0
        self.assertEqual(o["environment"], {"PAAS_RELEASE": s["release"], "PAAS_APP": "hello", "PAAS_ENV": "production", **legacy})
        self.ctx.p["legacy_app_env"] = False
        self.assertEqual(set(pctl.render_override(self.ctx, s)["services"]["web"]["environment"]) & set(pctl.LEGACY_APP_ENV), set())
        self.ctx.p["legacy_app_env"] = True
        s["compose"]["services"]["web"]["stop_grace_period"] = "35s"
        self.assertEqual(pctl.render_override(self.ctx, s)["services"]["web"]["stop_grace_period"], "35s")
        self.assertEqual(pctl.release_stop_timeout(s), 35)
        s["compose"]["services"]["web"]["stop_grace_period"] = "10m"
        self.assertEqual(pctl.render_override(self.ctx, s)["services"]["web"]["stop_grace_period"], "120s")   # capped
        self.assertEqual(pctl.release_stop_timeout(None), 10)

    def test_sealed_egress_gets_its_own_internal_network(self):
        s = self.spec()
        self.assertEqual(pctl.render_override(self.ctx, s)["networks"]["paas_app"]["name"], "paas.hello.production")
        s["env_config"]["egress"] = "none"
        o = pctl.render_override(self.ctx, s)
        self.assertEqual(o["networks"]["paas_app"]["name"], "paas.hello.production.sealed")
        self.assertTrue(o["networks"]["default"]["internal"])        # compose's own project network is sealed too
        self.assertEqual(pctl.app_net_names("hello", "production"), ("paas.hello.production", "paas.hello.production.sealed"))
        paas = {"route_service": "web", "port": 8080, "health_path": "/healthz"}
        v = pctl.check_policy(self.ctx, "hello", paas, {**self.envc(), "egress": "partial"}, good_compose())
        self.assertTrue(any("egress must be" in x for x in v), v)
        self.assertFalse(any("egress" in x for x in pctl.check_policy(self.ctx, "hello", paas, {**self.envc(), "egress": "none"}, good_compose())))

    def test_wildcard_tenant_hosts_on_an_app_domain(self):
        paas = {"route_service": "web", "port": 8080, "health_path": "/healthz"}
        own = self.ctx.p["domain"]
        self.ctx.p["allowed_domains"] = [own, "shop.test"]
        pol = lambda hosts: pctl.check_policy(self.ctx, "hello", paas, {**self.envc(), "hosts": hosts}, good_compose())
        self.assertEqual([x for x in pol(["shop.test", "www.shop.test", "*.shop.test"]) if "host" in x], [])   # the app owns its domain
        self.assertTrue(any("platform's own hosts" in x for x in pol([f"*.{own}"])))
        self.assertTrue(any("reserved" in x for x in pol([f"www.{own}", own])))
        self.assertTrue(any("invalid host" in x for x in pol(["*.*.shop.test"])))
        routes = {"a/production": {"hosts": ["*.shop.test"], "upstream": "a-1:80", "release": "r1"},
                  "b/production": {"hosts": ["x.shop.test"], "upstream": "b-1:80", "release": "r2"}}
        hosts = [r["match"][0]["host"] for r in [x for srv in pctl.render_caddy(self.ctx, routes)["apps"]["http"]["servers"].values() for x in srv["routes"]]
                 if r.get("match") and "upstreams" in json.dumps(r)]
        self.assertLess(hosts.index(["x.shop.test"]), hosts.index(["*.shop.test"]))   # exact before wildcard

    def test_vercel_compat_is_declared_never_implied(self):
        s = self.spec()
        self.assertNotIn("VERCEL_ENV", pctl.render_override(self.ctx, s)["services"]["web"]["environment"])
        s["env_config"]["compat"] = "vercel"; s["env_config"]["hosts"] = ["app.example.org"]
        e = pctl.render_override(self.ctx, s)["services"]["web"]["environment"]
        self.assertEqual((e["VERCEL_ENV"], e["VERCEL_URL"]), ("production", "app.example.org"))
        self.assertNotIn("VERCEL", e)                     # would make libraries call Vercel-only endpoints
        s["env"] = "staging"
        self.assertEqual(pctl.compat_environment(s)["VERCEL_ENV"], "preview")
        paas = {"route_service": "web", "port": 8080, "health_path": "/healthz"}
        v = pctl.check_policy(self.ctx, "hello", paas, {**self.envc(), "compat": "heroku"}, good_compose())
        self.assertTrue(any("compat must be" in x for x in v), v)

    def test_plain_variables_reach_the_services_that_get_the_secrets(self):
        s = self.spec()
        s["compose"]["services"]["worker"] = dict(s["compose"]["services"]["web"])
        s["env_config"]["variables"] = {"APP_ENV": "preview", "DATA_NAMESPACE": "production"}
        o = pctl.render_override(self.ctx, s)["services"]
        self.assertEqual((o["web"]["environment"]["APP_ENV"], o["web"]["environment"]["DATA_NAMESPACE"]),
                         ("preview", "production"))
        self.assertEqual(o["web"]["environment"]["PAAS_ENV"], "production")      # the platform's own names stay
        self.assertNotIn("APP_ENV", o["worker"]["environment"])                  # only where the secrets go
        s["env_config"]["secrets_for"] = ["web", "worker"]
        self.assertEqual(pctl.render_override(self.ctx, s)["services"]["worker"]["environment"]["APP_ENV"], "preview")
        s["_secret_keys"] = ["APP_ENV"]                                          # one name, two sources: refused
        with self.assertRaises(pctl.PctlError):
            pctl.render_override(self.ctx, s)
        s["_secret_keys"] = []
        s["meta"]["bindings"] = {"DATA_NAMESPACE": {"service": "pg", "inject": "env"}}
        with self.assertRaises(pctl.PctlError):
            pctl.render_override(self.ctx, s)

    def test_plain_variables_are_checked(self):
        paas = {"route_service": "web", "port": 8080, "health_path": "/healthz"}
        pol = lambda variables: [x for x in pctl.check_policy(self.ctx, "hello", paas, {**self.envc(), "variables": variables},
                                                              good_compose()) if "variable" in x]
        self.assertEqual(pol({"APP_ENV": "preview", "MEDIA_STORAGE_BACKEND": "database"}), [])
        for bad in ({"app_env": "x"}, {"PAAS_ENV": "production"}, {"VERCEL_ENV": "production"},
                    *({k: "x"} for k in pctl.LEGACY_APP_ENV[:1]), {"PORT": 8080}, {"NOTE": "two\nlines"}, {"BIG": "x" * 5000}):
            self.assertTrue(pol(bad), bad)
        self.assertTrue(pol(["APP_ENV=preview"]))
        self.assertTrue(pol({f"V{i}": "x" for i in range(65)}))

    def test_variables_are_part_of_the_release(self):
        self.assertNotIn("variables", pctl.env_config(self.ctx, PAAS, "production"))   # undeclared: ids unchanged
        a = pctl.env_config(self.ctx, {**PAAS, "env": {"production": {**PAAS["env"]["production"], "variables": {"A": "1"}}}},
                            "production")
        self.assertEqual(a["variables"], {"A": "1"})

    def test_env_bindings_never_reach_the_persisted_override(self):
        s = self.spec()
        s["meta"]["bindings"] = {"DATABASE_URL": {"service": "pg", "inject": "env"}, "CACHE_URL": {"service": "vk"}}
        s["_binding_env"] = {"DATABASE_URL": "postgresql://app:Zq9wXk2mP4vR7tY1@172.30.0.10:5432/app"}
        o = pctl.render_override(self.ctx, s)
        text = json.dumps(o)
        self.assertNotIn("Zq9wXk2mP4vR7tY1", text)
        self.assertEqual(o["services"]["web"]["env_file"], [str(self.ctx.run / "secrets" / s["project"] / ".binding.env")])
        self.assertNotIn("DATABASE_URL", o["services"]["web"]["environment"])
        self.assertEqual(pctl.binding_env_text(s["_binding_env"]),
                         "DATABASE_URL='postgresql://app:Zq9wXk2mP4vR7tY1@172.30.0.10:5432/app'\n")
        with self.assertRaises(pctl.PctlError):
            pctl.binding_env_text({"X": "it's"})
        s["meta"]["bindings"]["DATABASE_URL"]["inject"] = "file"
        self.assertNotIn("env_file", pctl.render_override(self.ctx, s)["services"]["web"])

    def test_databases_under_blue_green_are_refused(self):
        paas = {"route_service": "web", "port": 8080, "health_path": "/healthz"}
        comp = good_compose()
        comp["services"]["db"] = {"image": "127.0.0.1:5000/postgres@sha256:" + "b" * 64, "user": "10001:10001",
                                  "volumes": [{"type": "volume", "source": "pgdata", "target": "/var/lib/postgresql/data"}]}
        v = pctl.check_policy(self.ctx, "hello", paas, self.envc(), comp)
        self.assertTrue(any("two copies would run on the same data" in x for x in v), v)
        v = pctl.check_policy(self.ctx, "hello", paas, self.envc(strategy="recreate"), comp)
        self.assertFalse(any("same data" in x for x in v))
        comp["services"]["db"]["stop_grace_period"] = "5m"
        self.assertTrue(any("above 120s" in x for x in pctl.check_policy(self.ctx, "hello", paas, self.envc(strategy="recreate"), comp)))

    def test_override_enforces_platform_controls(self):
        o = pctl.render_override(self.ctx, self.spec(secrets=True))
        w = o["services"]["web"]
        self.assertEqual(w["cap_drop"], ["ALL"])
        self.assertIn("no-new-privileges:true", w["security_opt"])
        self.assertTrue(w["read_only"])
        self.assertEqual(w["mem_limit"], w["memswap_limit"])
        self.assertEqual(w["logging"]["driver"], "journald")
        self.assertIn("paas_app", w["networks"])
        self.assertIn("default", w["networks"])
        self.assertEqual(o["networks"]["paas_app"], {"name": "paas.hello.production", "external": True})
        self.assertEqual(o["volumes"]["data"], {"name": "paas.hello.production.data", "external": True})
        self.assertTrue(o["secrets"]["API_TOKEN"]["file"].endswith("/secrets/hello-production-01234567/API_TOKEN"))
        self.assertEqual(w["secrets"], [{"source": "API_TOKEN", "target": "API_TOKEN"}])

    def test_upstream_and_caddy(self):
        s = self.spec()
        self.assertEqual(pctl.upstream_for(s), "hello-production-01234567-web-1:8080")
        cfg = pctl.render_caddy(self.ctx, {"hello/production": {"hosts": ["hello.poc.test"],
                                                                 "upstream": pctl.upstream_for(s), "release": "r1"}})
        self.assertEqual(cfg["admin"]["listen"], "unix//run/caddy-admin/admin.sock")
        routes = cfg["apps"]["http"]["servers"]["edge"]["routes"]
        self.assertIs(routes[1], pctl.CLIENT_IP_ROUTE)  # the visitor's address, before every app route
        self.assertEqual(routes[2]["handle"][0]["status_code"], 403)  # ops host refused by default
        rp = routes[3]["handle"][0]
        self.assertEqual(rp["upstreams"][0]["dial"], "hello-production-01234567-web-1:8080")
        self.assertEqual(rp["stream_close_delay"], "5m")
        self.assertEqual(routes[-1]["handle"][0]["status_code"], 404)
        # deterministic: same routes -> byte-identical config
        self.assertEqual(pctl.canonical(cfg), pctl.canonical(pctl.render_caddy(self.ctx, {
            "hello/production": {"hosts": ["hello.poc.test"], "upstream": pctl.upstream_for(s), "release": "r1"}})))


    def test_live_routing_config(self):
        s = self.spec()
        routes = {"hello/production": {"hosts": ["hello.poc.test"], "upstream": pctl.upstream_for(s), "release": "r1"}}
        cfg = pctl.render_caddy(self.ctx, routes, live=True)
        h = cfg["apps"]["http"]["servers"]["edge"]["routes"][3]["handle"]
        self.assertEqual(h[0], {"handler": "vars", "paas_up": "{file./srv/live/hello.production.up}",
                                "paas_rel": "{file./srv/live/hello.production.rel}"})
        self.assertEqual(h[1]["upstreams"][0]["dial"], "{http.vars.paas_up}")
        self.assertEqual(h[1]["headers"]["response"]["set"]["X-Paas-Release"], ["{http.vars.paas_rel}"])
        # a release switch changes only the files: the rendered config is byte-identical (no reload)
        routes2 = {"hello/production": dict(routes["hello/production"], upstream="other-1:8080", release="r2")}
        self.assertEqual(pctl.canonical(cfg), pctl.canonical(pctl.render_caddy(self.ctx, routes2, live=True)))
        self.assertNotEqual(pctl.canonical(pctl.render_caddy(self.ctx, routes)),
                            pctl.canonical(pctl.render_caddy(self.ctx, routes2)))

    def test_cdn_only_cache_lifetime_never_reaches_browsers(self):
        """Next.js sends ISR pages and RSC payloads with "s-maxage=N, stale-while-revalidate=M"; a browser honours the
        stale-while-revalidate part and served a previous build's payloads after a deploy (2026-12-04). The front door
        rewrites exactly those values, in both config modes; an app's own browser policy passes unchanged."""
        import re
        s = self.spec()
        routes = {"hello/production": {"hosts": ["hello.poc.test"], "upstream": pctl.upstream_for(s), "release": "r1"}}
        want = {"Cache-Control": [{"search_regexp": pctl.BROWSER_SWR_RE, "replace": "public, max-age=0, must-revalidate"}]}
        for live in (False, True):
            h = pctl.render_caddy(self.ctx, routes, live=live)["apps"]["http"]["servers"]["edge"]["routes"][3]["handle"]
            self.assertEqual(h[-1]["headers"]["response"]["replace"], want)
        self.assertNotIn("{", pctl.BROWSER_SWR_RE)            # Caddy would read braces as a placeholder
        rx = re.compile(pctl.BROWSER_SWR_RE)                   # the pattern uses only syntax Python and RE2 share
        rewritten = ["s-maxage=3600, stale-while-revalidate=82800", "s-maxage=60, stale-while-revalidate=3540",
                     "s-maxage=1, stale-while-revalidate", "S-MaxAge=5, Stale-While-Revalidate=7",
                     "public, s-maxage=60, stale-while-revalidate=30, stale-if-error=86400"]
        kept = ["s-maxage=31536000", "public, max-age=60, s-maxage=60", "public, max-age=60, stale-while-revalidate=300",
                "max-age=0, s-maxage=60, stale-while-revalidate=30", "private, s-maxage=1, stale-while-revalidate=5",
                "no-store, stale-while-revalidate=5", "private, no-cache, no-store, max-age=0, must-revalidate",
                "public, max-age=31536000, immutable", "public, s-maxage=600, max-age=600, must-revalidate", ""]
        for v in rewritten:
            self.assertEqual(rx.sub(pctl.BROWSER_REVALIDATE, v), pctl.BROWSER_REVALIDATE, v)
        for v in kept:
            self.assertEqual(rx.sub(pctl.BROWSER_REVALIDATE, v), v, v)

    def test_live_files_written_in_safe_order(self):
        routes = {"hello/production": {"hosts": ["h"], "upstream": "u-1:8080", "release": "r1"}}
        names = pctl.write_live(self.ctx, routes)
        d = self.ctx.state / "caddy" / "live"
        self.assertEqual(names, ["hello.production"])
        self.assertEqual((d / "hello.production.up").read_text(), "u-1:8080")
        self.assertEqual((d / "hello.production.rel").read_text(), "r1")
        self.assertEqual(oct((d / "hello.production.up").stat().st_mode & 0o777), "0o644")
        self.assertEqual(pctl.live_name("hello/pr-7"), "hello.pr-7")          # preview environments
        self.assertEqual(pctl.live_name("my-app/staging"), "my-app.staging")
        for bad in ("../x/production", "hello/prod/x", "Hello/production", "hello.x/production", "hello/pr-x",
                    "hello/pr-1234567"):
            with self.assertRaises(pctl.PctlError):
                pctl.live_name(bad)


class TestHostDirs(Base):
    """An app environment mounts a host directory only when the signed state asks for it AND the host's own
    platform.toml grants it (path + "app/env:rw|ro"); the platform renders the bind, compose never may."""

    def ctx_with(self, grants: str) -> "pctl.Ctx":
        conf = Path(self.tmp.name) / "platform-dirs.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.tmp.name}/state"\nrun_dir = "{self.tmp.name}/run"\n'
                        'domain = "poc.test"\n' + grants)
        return pctl.Ctx(conf)

    def setUp(self):
        super().setUp()
        self.media = Path(self.tmp.name) / "media"
        self.media.mkdir()

    def grant(self, *who, path=None):
        return (f'[host_dirs.media]\npath = "{path or self.media}"\n'
                f'grants = [{", ".join(repr(w).replace(chr(39), chr(34)) for w in who)}]\n')

    def test_both_sides_are_needed(self):
        want = self.envc(host_dirs={"media": "/srv/media"})
        self.assertEqual(pctl.host_dir_mounts(self.ctx, "hello", "production", self.envc()), ([], []))
        m, bad = pctl.host_dir_mounts(self.ctx, "hello", "production", want)            # asked, not granted
        self.assertEqual(m, [])
        self.assertIn("not granted on this host", bad[0])
        m, bad = pctl.host_dir_mounts(self.ctx_with(self.grant("other/production:rw")), "hello", "production", want)
        self.assertEqual(m, [])
        self.assertIn('no "hello/production:rw"', bad[0])
        m, bad = pctl.host_dir_mounts(self.ctx_with(self.grant("hello/production:rw")), "hello", "production", want)
        self.assertEqual((m, bad), ([{"type": "bind", "source": str(self.media), "target": "/srv/media",
                                      "read_only": False, "bind": {"create_host_path": False}}], []))
        m, _ = pctl.host_dir_mounts(self.ctx_with(self.grant("hello/production:ro")), "hello", "production", want)
        self.assertTrue(m[0]["read_only"])
        m, bad = pctl.host_dir_mounts(self.ctx_with(self.grant("hello/production:rwx")), "hello", "production", want)
        self.assertEqual(m, [])
        self.assertTrue(bad)

    def test_host_paths_and_targets_refused(self):
        link = Path(self.tmp.name) / "link"
        link.symlink_to(self.media)
        for path in ("/etc", "/etc/paas", "/var/lib/paas/x", "/root/x", "/", f"{self.media}/../media", str(link),
                     f"{self.tmp.name}/missing"):
            ctx = self.ctx_with(self.grant("hello/production:rw", path=path))
            m, bad = pctl.host_dir_mounts(ctx, "hello", "production", self.envc(host_dirs={"media": "/srv/media"}))
            self.assertEqual(m, [], path)
            self.assertTrue(bad, path)
        ctx = self.ctx_with(self.grant("hello/production:rw"))
        for target in ("/app", "/srv/../etc", "/run/secrets", "srv/media", "/srv/", 5):
            m, bad = pctl.host_dir_mounts(ctx, "hello", "production", self.envc(host_dirs={"media": target}))
            self.assertEqual(m, [], target)
            self.assertTrue(bad, target)
        m, bad = pctl.host_dir_mounts(ctx, "hello", "production", self.envc(host_dirs={"media": "/srv/m"}, preview=True))
        self.assertEqual((m, bad), ([], ["previews never mount host directories"]))

    def test_rendered_on_the_route_service_only(self):
        s = {"app": "hello", "env": "production", "release": "0123456789abcdef", "project": "hello-production-01234567",
             "compose": good_compose(), "env_config": self.envc(),
             "meta": {"route_service": "web", "port": 8080, "health_path": "/healthz", "backup_volumes": ["data"]},
             "secrets_sha256": None, "violations": []}
        self.assertNotIn("volumes", pctl.render_override(self.ctx, s)["services"]["web"])   # nothing declared: unchanged
        mount = {"type": "bind", "source": str(self.media), "target": "/srv/media", "read_only": True,
                 "bind": {"create_host_path": False}}
        s["meta"]["host_dirs"] = [mount]
        self.assertEqual(pctl.render_override(self.ctx, s)["services"]["web"]["volumes"], [mount])

    def test_granted_directories_are_backed_up(self):
        ctx = self.ctx_with(self.grant("hello/production:rw") +
                            f'[host_dirs.gone]\npath = "{self.tmp.name}/gone"\ngrants = []\n')
        self.assertEqual(pctl.host_dir_paths(ctx), [str(self.media)])
        self.assertEqual(pctl.host_dir_paths(self.ctx), [])


class TestRisk(Base):
    def spec(self, **envkw):
        return {"app": "hello", "env": "production", "release": "r2", "compose": good_compose(),
                "env_config": self.envc(**envkw), "secrets_sha256": None, "violations": []}

    def test_new_production_app_is_medium(self):
        r = pctl.assess_risk(self.ctx, self.spec(), None)
        self.assertEqual(r["level"], "medium")
        self.assertIn("new app/environment", r["reasons"])

    def test_image_bump_is_low(self):
        old = self.spec()
        new = self.spec()
        new["compose"]["services"]["web"]["image"] = DIGEST.replace("a" * 64, "b" * 64)
        r = pctl.assess_risk(self.ctx, new, old)
        self.assertEqual(r["level"], "low")

    def test_hostname_and_resource_change_is_high(self):
        old = self.spec()
        new = self.spec(hosts=["evil.poc.test"], memory="512m")
        new["secrets_sha256"] = "x"
        r = pctl.assess_risk(self.ctx, new, old)
        self.assertEqual(r["level"], "high")

    def test_capacity_admission_blocks(self):
        r = pctl.assess_risk(self.ctx, self.spec(memory="2g"), None)
        self.assertEqual(r["level"], "blocked")

    def test_policy_violation_blocks(self):
        s = self.spec()
        s["violations"] = ["bad"]
        self.assertEqual(pctl.assess_risk(self.ctx, s, None)["level"], "blocked")


if __name__ == "__main__":
    unittest.main()


# ----------------------------------------------------------------------------- review #2 + intelligence
spec_i = importlib.util.spec_from_file_location("intel", ROOT / "pctl" / "intel.py")
intel = importlib.util.module_from_spec(spec_i)
spec_i.loader.exec_module(intel)


class TestDurableIO(Base):
    def test_write_atomic_mode_and_tolerant_readers(self):
        p = Path(self.tmp.name) / "x" / "f.json"
        pctl.write_atomic(p, '{"a": 1}', mode=0o640)
        self.assertEqual(oct(p.stat().st_mode & 0o777), "0o640")
        p.write_text('{"torn"')
        self.assertEqual(pctl.read_json(p, {"d": 1}), {"d": 1})
        h = self.ctx.env_dir("hello", "production") / "history.jsonl"
        h.parent.mkdir(parents=True)
        h.write_text('{"release": "a", "result": "active"}\n{"release": "b", "res')
        self.assertEqual([r["release"] for r in self.ctx.history("hello", "production")], ["a"])

    def test_preview_expiry_dates(self):
        import datetime as dt
        self.assertTrue(pctl.preview_expired({"expires": dt.date(2000, 1, 1)}))
        self.assertFalse(pctl.preview_expired({"expires": dt.date(2999, 1, 1)}))
        self.assertTrue(pctl.preview_expired({"expires": "not a date"}))

    def test_redact_leaves_bare_configuration_words(self):
        # a sealed value such as APP_ENV=production must not turn every "production" in logs into [REDACTED]
        pctl._KNOWN_SECRETS.update({"production", "Sunsetboulevard7"})
        out = pctl.redact("deployed shop/production with Sunsetboulevard7")
        self.assertIn("shop/production", out)
        self.assertNotIn("Sunsetboulevard7", out)
        pctl._KNOWN_SECRETS.discard("production")

    def test_offsite_copy_counts_only_a_fresh_delivery(self):
        import datetime as dt
        import types
        f = Path(self.tmp.name) / "offsite.json"
        ctx = types.SimpleNamespace(p={"offsite_status": str(f)})
        self.assertIsNone(pctl.offsite_copy(ctx))                       # no add-on: nothing leaves the host
        now = dt.datetime.now(dt.timezone.utc)
        f.write_text(json.dumps({"state": "delivered", "at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "name": "v.zip"}))
        self.assertEqual(pctl.offsite_copy(ctx)["where"], "Telegram")     # the label older add-ons imply
        f.write_text(json.dumps({"state": "delivered", "at": (now - dt.timedelta(hours=40)).isoformat()}))
        self.assertIsNone(pctl.offsite_copy(ctx))                       # stale: the risk is back
        f.write_text(json.dumps({"state": "failed", "at": now.isoformat()}))
        self.assertIsNone(pctl.offsite_copy(ctx))

    def test_redact_json_escaped(self):
        secret = 'p"a\\sséword123'
        pctl._KNOWN_SECRETS.add(secret)
        self.assertNotIn("ss", pctl.redact(json.dumps({"log": f"got {secret}"})).replace("REDACTED", ""))

    def test_safe_digest_skips_symlinks_and_caps_sparse(self):
        d = Path(self.tmp.name)
        (d / "real").write_bytes(b"x" * 10)
        (d / "link").symlink_to("/etc/hostname")
        with open(d / "sparse", "wb") as f:
            f.truncate(2 * 1024**3)
        self.assertIsNone(pctl.safe_digest(None, str(d / "link")))
        self.assertTrue(pctl.safe_digest(None, str(d / "sparse")).startswith("size:"))
        self.assertEqual(len(pctl.safe_digest(None, str(d / "real"))), 64)

    def test_raw_forbidden_flow_and_quoted(self):
        for text in ('web: {extends: {file: /dev/zero, service: a}}', '"include": [x]', "  env_file: a",
                     "volumes_from: [x]"):
            self.assertTrue(pctl.RAW_FORBIDDEN.search(text), text)
        self.assertFalse(pctl.RAW_FORBIDDEN.search("image: ghcr.io/extends-lib/app@sha256:aa"))

    def test_caller_roles(self):
        old = os.environ.pop("SUDO_UID", None)
        try:
            self.assertEqual(pctl.caller()[0], "admin" if os.geteuid() == 0 else "none")
            if os.geteuid() == 0:
                os.environ["SUDO_UID"] = "65534"   # nobody: in no paas-* group
                self.assertEqual(pctl.caller()[0], "none")
        finally:
            os.environ.pop("SUDO_UID", None)
            if old:
                os.environ["SUDO_UID"] = old


class TestPolicyReview2(Base):
    def test_service_names_and_health_bounds(self):
        c = good_compose()
        c["services"]["shop-production-abc-web-1"] = c["services"].pop("web")
        v = "\n".join(pctl.check_policy(self.ctx, "hello", {**PAAS, "route_service": "shop-production-abc-web-1"}, self.envc(), c))
        self.assertIn("service names must match", v)
        c = good_compose()
        c["services"]["web"]["healthcheck"].update(start_interval="1ms", timeout="10m", retries=99)
        v = "\n".join(pctl.check_policy(self.ctx, "hello", PAAS, self.envc(), c))
        for needle in ("start_interval", "timeout", "retries"):
            self.assertIn(needle, v)

    def test_secret_services_share_uid(self):
        c = good_compose()
        c["services"]["worker"] = {**c["services"]["web"], "user": "10002"}
        v = pctl.check_policy(self.ctx, "hello", PAAS, self.envc(secrets_for=["web", "worker"]), c)
        self.assertTrue(any("share one uid" in x for x in v))


class TestIntel(unittest.TestCase):
    def test_classify_failures(self):
        cases = {"secrets scope mismatch: file is bound": "secrets_scope", "Error: manifest unknown": "image_missing",
                 "container x is unhealthy": "health_timeout", "OOMKilled true": "oom",
                 "EROFS: read-only file system, open '/app/.next/cache'": "readonly_fs",
                 "pull access denied for ghcr.io/x": "registry_auth", "weird": "unknown"}
        for text, cls in cases.items():
            self.assertEqual(intel.classify_failure(text, "a", "b")["class"], cls, text)
        self.assertIn("a/b", " ".join(intel.classify_failure("secrets scope mismatch", "a", "b")["actions"]))
        self.assertEqual(intel.classify_failure("pull   ", "a", "b")["class"], "pull_failed")
        self.assertEqual(intel.classify_failure("pull manifest unknown", "a", "b")["class"], "image_missing")

    def test_signals_and_regression(self):
        lines = [json.dumps({"logger": "http.log.access.log0", "msg": "handled request", "request": {"host": "x.test"},
                             "status": 500 if i % 10 == 0 else 200, "duration": 0.01 * (1 + i % 5),
                             "resp_headers": {"X-Paas-Release": ["new" if i >= 100 else "old"]}}) for i in range(200)]
        lines.append("not json")
        reqs = intel.parse_access_logs(lines)
        sig = intel.release_signals(reqs, {"x.test"})
        self.assertEqual(sig["new"]["requests"], 100)
        self.assertAlmostEqual(sig["new"]["error_rate"], 0.1)
        old = dict(sig["old"], error_rate=0.0)
        self.assertEqual(intel.regression_verdict(sig["new"], old)["verdict"], "regression")
        self.assertEqual(intel.regression_verdict(sig["new"], sig["old"])["verdict"], "ok")
        self.assertEqual(intel.regression_verdict({"requests": 3}, sig["old"])["verdict"], "insufficient-data")

    def test_incremental_signals_histograms(self):
        t0 = 1_800_000_000.0
        reqs = [{"host": "x.test", "release": "new" if i % 2 else "old", "status": 502 if i % 20 == 1 else 200,
                 "ms": float(1 + i % 100), "ts": t0 + i} for i in range(1000)]
        reqs.append({"host": "other.test", "release": "zzz", "status": 200, "ms": 1.0, "ts": t0})
        store = {}
        intel.fold_requests(store, reqs[:400])
        intel.fold_requests(store, reqs[400:])  # incremental folding == one-shot folding
        one = intel.fold_requests({}, reqs)
        self.assertEqual(store["m"], one["m"])
        sig = intel.window_signals(store, {"x.test"}, t0)
        exact = intel.release_signals(reqs, {"x.test"})
        self.assertEqual(set(sig), {"new", "old"})
        for rel in sig:
            self.assertEqual(sig[rel]["requests"], exact[rel]["requests"])
            self.assertEqual(sig[rel]["errors_5xx"], exact[rel]["errors_5xx"])
            for p in ("p50_ms", "p95_ms", "p99_ms"):  # interpolated buckets stay close to exact percentiles
                self.assertLess(abs(sig[rel][p] - exact[rel][p]), max(3.0, 0.15 * exact[rel][p]), (rel, p))
        self.assertEqual(intel.window_signals(store, {"x.test"}, t0 + 2000), {})
        old_minute = str(int(t0 // 60) - intel.SIG_KEEP_MIN - 5)
        store["m"][old_minute] = {"x.test|old": [1, 0, 1.0] + [0] * len(intel.LAT_EDGES)}
        intel.fold_requests(store, [])
        self.assertNotIn(old_minute, store["m"])

    def test_traffic_counts_each_app_per_minute(self):
        t0 = 1_800_000_000.0 - 1_800_000_000.0 % 60       # start of a minute
        reqs = [{"host": "a.test", "release": "r1", "status": 500 if i == 0 else 200, "ms": 5.0, "ts": t0 + i}
                for i in range(120)]                         # 60 in each of the first two minutes, one error
        reqs += [{"host": "www.b.test", "release": "r2", "status": 200, "ms": 40.0, "ts": t0 + 60 + i} for i in range(30)]
        reqs += [{"host": "stray.test", "release": "r9", "status": 200, "ms": 1.0, "ts": t0 + 61}]
        reqs += [{"host": "a.test", "release": "r1", "status": 200, "ms": 1.0, "ts": t0 + 125}]  # the minute in progress
        store = intel.fold_requests({}, reqs)
        out = intel.traffic(store, {"a/production": {"a.test"}, "b/production": {"www.b.test", "b.test"}}, t0 + 130, 3)
        by = {a["key"]: a for a in out["apps"]}
        self.assertEqual(out["minutes"], 3)
        self.assertEqual(out["until"], t0 + 120)               # only complete minutes
        self.assertEqual(by["a/production"]["requests"], [0, 60, 60])
        self.assertEqual(by["a/production"]["errors"], [0, 1, 0])
        # the last 60 s: the request of the minute in progress, and 50 of the 60 s of the minute before it
        self.assertEqual(by["a/production"]["per_second"], round((1 + 60 * 50 / 60) / 60, 2))
        self.assertEqual((by["a/production"]["app"], by["a/production"]["env"]), ("a", "production"))
        self.assertEqual(by["b/production"]["requests"], [0, 0, 30])
        self.assertEqual(by["b/production"]["window"]["requests"], 30)
        self.assertEqual(by["other"]["requests"], [0, 0, 1])
        self.assertIsNone(by["other"]["app"])
        self.assertEqual(out["total"]["requests"], [0, 60, 91])
        self.assertEqual(out["total"]["window"]["errors_5xx"], 1)
        quiet = intel.traffic(store, {"c/staging": {"c.test"}}, t0 + 130 + 3600, 5)
        self.assertEqual(quiet["apps"][0]["requests"], [0] * 5)
        self.assertEqual(quiet["apps"][0]["window"], {"requests": 0})
        self.assertEqual([a["key"] for a in quiet["apps"]], ["c/staging"])   # no "other" row without traffic

    def test_traffic_shows_a_visit_in_the_minute_it_came(self):
        """Release gate 0.23.0 r5: right after 60 requests Bridge read 0/min for the app (the rate was the last
        complete minute alone, so a visit showed only once its minute had ended)."""
        t0 = 1_800_000_000.0 - 1_800_000_000.0 % 60
        reqs = [{"host": "hello.test", "release": "r1", "status": 200, "ms": 2.0, "ts": t0 + 20 + i / 20} for i in range(60)]
        reqs += [{"host": "stray.test", "release": "r9", "status": 200, "ms": 1.0, "ts": t0 + 21}]
        store = intel.fold_requests({}, reqs)
        out = intel.traffic(store, {"hello/production": {"hello.test"}}, t0 + 30, 30)
        by = {a["key"]: a for a in out["apps"]}
        self.assertEqual(by["hello/production"]["per_second"], 1.0)        # 60 in the last 60 s
        self.assertEqual(by["hello/production"]["requests"], [0] * 30)     # the series: complete minutes only
        self.assertIn("other", by)                                         # the stray host shows at once too
        self.assertEqual(out["total"]["per_second"], round(61 / 60, 2))
        later = intel.traffic(store, {"hello/production": {"hello.test"}}, t0 + 90, 30)   # half into the next minute
        self.assertEqual(later["apps"][0]["per_second"], 0.5)                # 60 * 30 s of 60 still in the window
        self.assertEqual(later["apps"][0]["requests"][-1], 60)

    def test_release_diff(self):
        a = {"release": "a" * 64, "compose": good_compose(), "env_config": {"memory": "128m", "hosts": ["x.test"]}, "secrets_sha256": "1"}
        b = json.loads(json.dumps(a))
        b["release"] = "b" * 64
        b["compose"]["services"]["web"]["image"] = DIGEST.replace("a" * 64, "c" * 64)
        b["compose"]["services"]["web"]["environment"] = {"MODE": "fast"}
        b["env_config"]["memory"] = "256m"
        b["secrets_sha256"] = "2"
        d = intel.release_diff(a, b)
        self.assertEqual({c["area"] for c in d["changes"]}, {"image", "environment", "resources", "secrets"})

    def test_detect_framework(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            (root / "package.json").write_text('{"dependencies": {"next": "15.0.0"}}')
            (root / "next.config.mjs").write_text("export default { output: 'standalone' }")
            d = intel.detect_framework(root)
            self.assertEqual((d["framework"], d["port"], d["warnings"]), ("nextjs", 3000, []))
            (root / "next.config.mjs").write_text("export default {}")
            self.assertTrue(intel.detect_framework(root)["warnings"])
            (root / "package.json").write_text('{"dependencies": {"@modelcontextprotocol/sdk": "1"}}')
            self.assertEqual(intel.detect_framework(root)["framework"], "mcp-node")

    def test_automation_state_and_doctor(self):
        def show(timer_on, failed=()):
            blocks = []
            for n in pctl.AUTOMATION_JOBS:
                blocks.append(f"Id=paas-{n}.timer\nUnitFileState={'enabled' if timer_on else 'disabled'}\n"
                              f"ActiveState={'active' if timer_on else 'inactive'}\n"
                              f"LastTriggerUSec={'Wed 2026-12-02 08:21:24 UTC' if n != 'backup' else ''}\nResult=success")
                blocks.append(f"Id=paas-{n}.service\nUnitFileState=static\n"
                              f"ActiveState={'failed' if n in failed else 'inactive'}\n"
                              f"Result={'exit-code' if n in failed else 'success'}\nLastTriggerUSec=")
            blocks.append("Id=paas-console.socket\nUnitFileState=enabled\nActiveState=active")
            return "\n\n".join(blocks) + "\n"
        timers = [{"next": 1796199714263028, "last": 1796199684242325, "unit": "paas-reconcile.timer"},
                  {"next": 0, "unit": "paas-watchdog.timer"}, {"unit": "paas-metrics.timer"}]
        on = pctl.automation_state(pctl.parse_unit_show(show(True)), timers)
        self.assertEqual(on["mode"], "on")
        self.assertEqual(on["jobs"][0]["last_run"], "2026-12-02T08:21:24Z")
        self.assertEqual(on["jobs"][0]["next_run"], "2026-12-02T08:21:54Z")
        self.assertEqual([j["next_run"] for j in on["jobs"][1:]], [None] * (len(pctl.AUTOMATION_JOBS) - 1))
        self.assertIsNone(on["jobs"][3]["last_run"])                       # backup: not run yet
        self.assertIsNone(pctl.unit_time("n/a"))
        self.assertTrue(on["console"]["listening"])
        st = {"proxy": True, "apps": []}
        doc = lambda a: intel.doctor(st, {"findings": []}, {"issues": []}, {}, {}, [], 1.0, None, a)
        self.assertEqual(doc(on), [])
        bad = pctl.automation_state(pctl.parse_unit_show(show(True, failed=("metrics", "reconcile"))))
        f = doc(bad)
        self.assertEqual([x["title"] for x in f], ["Background job 'reconcile' failed", "Background job 'metrics' failed"])
        self.assertEqual([x["severity"] for x in f], ["high", "medium"])
        off = pctl.automation_state(pctl.parse_unit_show(show(False)))
        self.assertEqual((off["mode"], [x["severity"] for x in doc(off)]), ("off", ["low"]))
        part = pctl.parse_unit_show(show(True))
        part["paas-audit.timer"]["ActiveState"] = "inactive"
        f = doc(pctl.automation_state(part))
        self.assertEqual((f[0]["severity"], f[0]["title"]), ("medium", "Some background jobs are off: audit"))
        self.assertEqual(pctl.automation_state({})["mode"], "off")
        # an owner pause is a decision, not a fault: mode stays "on", doctor says why (low)
        held = pctl.parse_unit_show(show(True))
        held["paas-reconcile.timer"]["ActiveState"] = "inactive"
        pause = {"reconcile": {"since": "2026-12-02T09:00:00Z", "reason": "until virtio + GitOps trust", "by": "root"}}
        st_ = pctl.automation_state(held, [], pause)
        self.assertEqual((st_["mode"], st_["jobs"][0]["paused"]["reason"]), ("on", "until virtio + GitOps trust"))
        f = doc(st_)
        self.assertEqual([(x["severity"], x["title"]) for x in f],
                         [("low", "Automatic reconcile paused by root: until virtio + GitOps trust")])
        self.assertIn("not applied", f[0]["observations"][1])
        # a paused job whose timer runs anyway is a contradiction worth a high finding
        f = doc(pctl.automation_state(pctl.parse_unit_show(show(True)), [], pause))
        self.assertEqual(f[0]["severity"], "high")

    def test_doctor_on_state_signing(self):
        st = {"proxy": True, "apps": []}
        def doc(path, kind="local path"):
            go = {"repo": {"kind": kind, "synthetic": kind == "local path"},
                  "signers": [{"principal": "p", "fingerprint": "SHA256:" + "x" * 43, "private_key_on_host": path}]}
            return [(x["severity"], x["title"], x["actions"][0]["command"]) for x in
                    intel.doctor(st, {"findings": []}, {"issues": []}, {}, {}, [], 1.0, gitops=go)
                    if "sign" in x["title"] or "desired state" in x["title"].lower()]
        # an older key on the host: medium, with the command that moves it
        self.assertEqual(doc("/root/.poc/signing"),
                         [("medium", "Desired state can be signed on this host (p)", "sudo pctl setup --move-signer"),
                          ("low", "Desired state comes from a local repository on this host", "move the state repository to GitHub")])
        # the standalone setup's own key: one information line that says the trade-off
        f = doc(intel.STANDALONE_KEY)
        self.assertEqual([x[0] for x in f], ["info"]); self.assertIn("keeps and signs its own desired state", f[0][1])
        # a remote repository with a key on the host: still medium, and the advice is an off-host key
        self.assertEqual(doc(intel.STANDALONE_KEY, "remote")[0][0], "medium")

    def test_doctor_is_evidence_based(self):
        st = {"proxy": False, "apps": [{"app": "a", "env": "production", "pending": None,
              "containers": [{"name": "a-1", "state": "running", "health": "unhealthy", "restarts": 4}]}]}
        f = intel.doctor(st, {"findings": []}, {"issues": []}, {"memory": {"budget": 100, "committed": 90}},
                         {"a/production": [{"release": "r", "result": "failed", "stage": "health", "ts": "t", "logs": "x is unhealthy"}]},
                         [], None)
        titles = [x["title"] for x in f]
        self.assertEqual(f[0]["severity"], "critical")
        self.assertTrue(any("unhealthy" in t for t in titles))
        self.assertTrue(all(x["observations"] for x in f))
        self.assertTrue(any("No successful backup" in t for t in titles))


class TestAutomationPause(Base):
    """A paused job stays off: autodeploy's upload trigger with its timer, and through an upgrade's bootstrap."""
    def test_autodeploy_pause_holds_the_timer_and_the_upload_trigger(self):
        calls = []
        with mock.patch.object(pctl, "run", lambda cmd, **kw: calls.append(cmd)), \
             mock.patch.object(pctl, "automation", lambda ctx: {}):
            pctl.automation_set(self.ctx, "autodeploy", True, "upgrade")
            pctl.automation_set(self.ctx, "autodeploy", False)
            pctl.automation_set(self.ctx, "backup", True, "disk")
        self.assertEqual(calls, [["systemctl", "disable", "--now", "paas-autodeploy.timer", "paas-autodeploy.path"],
                                 ["systemctl", "enable", "--now", "paas-autodeploy.timer", "paas-autodeploy.path"],
                                 ["systemctl", "disable", "--now", "paas-backup.timer"]])

    def test_bootstrap_reads_the_pauses_before_it_enables_autodeploy(self):
        b = (Path(__file__).resolve().parents[2] / "host" / "bootstrap.sh").read_text()
        read = b.index("paused=$(python3")
        self.assertLess(read, b.index("for u in paas-intake.socket paas-autodeploy.timer paas-autodeploy.path"))
        self.assertIn('[[ $u == paas-autodeploy.* && " $paused " == *" autodeploy "* ]]', b)
        self.assertEqual(b.count("paused=$(python3"), 1)


class TestConsoleHosts(unittest.TestCase):
    def test_loopback_any_port_foreign_names_refused(self):
        cspec = importlib.util.spec_from_file_location("console", ROOT / "pctl" / "console.py")
        console = importlib.util.module_from_spec(cspec)
        cspec.loader.exec_module(console)
        allowed = {"127.0.0.1:7070", "localhost:7070", "ops.example.com"}
        ok = ["127.0.0.1:7070", "127.0.0.1:17070", "LOCALHOST:8080", "[::1]:7070", "127.0.0.1", "ops.example.com"]
        bad = ["evil.example:7070", "127.0.0.1.evil.example:7070", "127.0.0.2:7070", "127.0.0.1:0", "127.0.0.1:65536",
               "127.0.0.1:7070@evil", "localhost.evil:7070", "", "127.0.0.1:70a", "ops.example.com:7070"]
        self.assertEqual([h for h in ok if not console.host_allowed(h, allowed)], [])
        self.assertEqual([h for h in bad if console.host_allowed(h, allowed)], [])


class TestRecovery(Base):
    def test_recovery_kit_round_trip(self):
        import shutil, subprocess, tarfile, io
        if not shutil.which("age-keygen"):
            self.skipTest("age not installed")
        kd = Path(self.tmp.name) / "keys"; kd.mkdir()
        (kd / "restic.pass").write_text("correct horse battery staple\n"); (kd / "host.agekey").write_text("AGE-SECRET-KEY-TEST\n")
        self.ctx.p["age_identity"] = str(kd / "host.agekey")
        env = Path(self.tmp.name) / "backup.env"; env.write_text("RESTIC_REPOSITORY=rest:http://127.0.0.1:8000/x\n")
        self.ctx.p["backup_env"] = str(env)
        ident = Path(self.tmp.name) / "owner.key"
        subprocess.run(["age-keygen", "-o", str(ident)], capture_output=True, check=True)
        rec = [l.split(": ")[1] for l in ident.read_text().splitlines() if l.startswith("# public key")][0]
        out = Path(self.tmp.name) / "kit.age"
        res = pctl.recovery_kit(self.ctx, rec, False, out)
        self.assertEqual(oct(out.stat().st_mode & 0o777), "0o600")
        self.assertNotIn("correct horse", out.read_bytes().decode(errors="replace"))
        tgz = subprocess.run(["age", "-d", "-i", str(ident), str(out)], capture_output=True, check=True).stdout
        names = tarfile.open(fileobj=io.BytesIO(tgz)).getnames()
        self.assertIn("keys/restic.pass", names); self.assertIn("RECOVERY.md", names)
        st = pctl.backup_status(self.ctx)
        self.assertTrue(st["keys_escrowed"]); self.assertTrue(res["encrypted_to"].startswith("public key age1"))
        (kd / "restic.pass").write_text("rotated\n")
        self.assertTrue(pctl.backup_status(self.ctx)["keys_changed_since_kit"])
        with self.assertRaises(pctl.PctlError):
            pctl.recovery_kit(self.ctx, None, False, out)


class TestCommitTrust(Base):
    """Verified merges: a GitHub-style merge is applied only when its content is provably the merge of
    owner-signed work onto a trusted base. Real git + real SSH signatures."""
    def setUp(self):
        super().setUp()
        import shutil, subprocess
        if not shutil.which("ssh-keygen"):
            self.skipTest("ssh-keygen missing")
        self.sp = subprocess
        t = Path(self.tmp.name)
        for who in ("owner", "stranger"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", who, "-f", str(t / who)], check=True)
        (t / "allowed").write_text(f'owner@example namespaces="git" {(t / "owner.pub").read_text().split()[0]} '
                                   f'{(t / "owner.pub").read_text().split()[1]}\n')
        self.ctx.p["allowed_signers"] = str(t / "allowed")
        self.repo = t / "r"; self.repo.mkdir()
        self.g("init", "-q", "-b", "main")
        self.commit("a.txt", "1", "owner")

    def g(self, *a, key=None):
        t = Path(self.tmp.name)
        cfg = ["-c", "user.name=t", "-c", "user.email=t@example", "-c", "gpg.format=ssh", "-c", "commit.gpgsign=false"]
        if key:
            cfg += ["-c", f"user.signingkey={t / key}", "-c", "commit.gpgsign=true"]
        env = {"PATH": "/usr/bin:/bin", "HOME": str(t), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
        return self.sp.run(["git", *cfg, "-C", str(self.repo), *a], check=True, capture_output=True, text=True, env=env).stdout.strip()

    def commit(self, f, content, key=None):
        (self.repo / f).write_text(content)
        self.g("add", f); self.g("commit", "-q", "-m", f"{f}={content}", key=key)
        return self.g("rev-parse", "HEAD")

    def merge(self, branch, tamper=False):
        self.g("merge", "--no-ff", "--no-commit", branch)
        if tamper:
            (self.repo / "evil.txt").write_text("injected"); self.g("add", "evil.txt")
        self.g("commit", "-q", "-m", f"Merge {branch} (forge, unsigned)")
        return self.g("rev-parse", "HEAD")

    def trust(self, rev, last=""):
        return pctl.commit_trust(self.ctx, self.repo, rev, last)

    def test_signed_and_verified_merges(self):
        base = self.g("rev-parse", "HEAD")
        self.assertEqual(self.trust(base)["how"], "signed")
        self.g("checkout", "-q", "-b", "feat"); self.commit("b.txt", "2", "owner"); self.g("checkout", "-q", "main")
        m = self.merge("feat")
        self.assertFalse(self.trust(m, base)["ok"])                       # opt-in only
        self.ctx.p["accept_verified_merges"] = True
        tr = self.trust(m, base)
        self.assertEqual((tr["ok"], tr["how"], tr["signer"]), (True, "verified merge", "owner@example"))
        # a second merge on top: its first parent is the previous verified merge (recursion)
        self.g("checkout", "-q", "-b", "feat2"); self.commit("c.txt", "3", "owner"); self.g("checkout", "-q", "main")
        m2 = self.merge("feat2")
        self.assertEqual(self.g("rev-parse", "HEAD^1"), m)              # first parent is the unsigned merge
        self.assertTrue(self.trust(m2, base)["ok"])
        self.assertTrue(self.trust(m2, "")["ok"])                       # fresh host: chain proven down to a signed commit

    def test_refusals(self):
        self.ctx.p["accept_verified_merges"] = True
        base = self.g("rev-parse", "HEAD")
        self.g("checkout", "-q", "-b", "evil"); self.commit("b.txt", "2", "stranger"); self.g("checkout", "-q", "main")
        self.assertIn("not signed by an allowed signer", self.trust(self.merge("evil"), base)["reason"])
        self.g("reset", "-q", "--hard", base)
        self.g("checkout", "-q", "-b", "ok"); self.commit("b.txt", "2", "owner"); self.g("checkout", "-q", "main")
        self.assertIn("differs from merge-tree", self.trust(self.merge("ok", tamper=True), base)["reason"])
        self.g("reset", "-q", "--hard", base)
        self.assertIn("two-parent merge", self.trust(self.commit("d.txt", "4"), base)["reason"])   # unsigned direct push


class TestGitopsStatus(Base):
    @unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen")
    def test_signer_with_private_key_on_host_is_flagged(self):
        import subprocess
        t = Path(self.tmp.name)
        (t / "keys").mkdir()
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "ci", "-f", str(t / "keys" / "ci")], check=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "owner", "-f", str(t / "owner")], check=True)
        (t / "owner").unlink()                                   # the owner's private key is NOT on this host
        allowed = t / "allowed"
        allowed.write_text("".join(f'{who} namespaces="git" {" ".join(p.read_text().split()[:2])}\n'
                                   for who, p in (("ci", t / "keys" / "ci.pub"), ("owner", t / "owner.pub"))))
        self.ctx.p["allowed_signers"] = str(allowed)
        old = pctl.KEY_SEARCH
        pctl.KEY_SEARCH = (str(t / "keys"), str(t))
        try:
            g = pctl.gitops_status(self.ctx)
        finally:
            pctl.KEY_SEARCH = old
        by = {s["principal"]: s for s in g["signers"]}
        self.assertEqual(by["ci"]["private_key_on_host"], str(t / "keys" / "ci"))
        self.assertIsNone(by["owner"]["private_key_on_host"])
        fp = subprocess.run(["ssh-keygen", "-lf", str(t / "owner.pub")], capture_output=True, text=True).stdout.split()[1]
        self.assertEqual(by["owner"]["fingerprint"], fp)
        self.assertEqual(g["repo"]["kind"], "not configured")


class TestEpochs(unittest.TestCase):
    def test_epoch_lock_rules_never_lock_restic_lock_files(self):
        import datetime as dt
        r = pctl.lock_rules(dt.date(2026, 12, 2), 3, 45)
        prefixes = [x["prefix"] for x in r["lock"]["rules"]]
        self.assertIn("epoch-2026-12/data/", prefixes); self.assertIn("epoch-2027-02/snapshots/", prefixes)
        self.assertFalse(any("locks" in x for x in prefixes))
        self.assertTrue(all(x["condition"] == {"type": "Age", "maxAgeSeconds": 45 * 86400} for x in r["lock"]["rules"]))
        self.assertEqual(r["lifecycle"]["rules"][0]["deleteObjectsTransition"]["condition"]["maxAge"], 80 * 86400)
        self.assertEqual(pctl.backup_epoch(dt.datetime(2027, 1, 31, tzinfo=dt.timezone.utc)), "epoch-2027-01")
        with self.assertRaises(pctl.PctlError):
            pctl.lock_rules(dt.date(2026, 12, 2), 3, 7)            # shorter than an epoch: newest snapshot unprotected


class TestDriftWithoutPrivileges(unittest.TestCase):
    """The hardened Bridge broker is root without CAP_SETUID: it must never render drift (that would fail) nor
    cache its failure (that reads as drift everywhere); it reads what a privileged run left."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ctx = type("C", (), {"run": Path(self.tmp.name)})()
        self.calls = 0
        self._drift, self._can = pctl.drift, pctl.can_drop_privileges

        def fake_drift(ctx):
            self.calls += 1
            return {"issues": ["x/y: running a but desired b"]}
        pctl.drift = fake_drift

    def tearDown(self):
        pctl.drift, pctl.can_drop_privileges = self._drift, self._can
        self.tmp.cleanup()

    def test_broker_renders_through_pid1_as_nobody_never_as_root(self):
        import os as _os
        seen = []
        saved = (pctl.run, _os.geteuid, pctl.can_drop_privileges)
        src = Path(self.tmp.name) / "app"; src.mkdir(); (src / "compose.yaml").write_text("services: {}\n")
        try:
            pctl.run = lambda cmd, **kw: (seen.append(cmd), type("R", (), {"stdout": "{}"})())[1]
            _os.geteuid = lambda: 0
            pctl.can_drop_privileges = lambda *a: False
            _os.environ["PAAS_SANDBOX_DIR"] = str(Path(self.tmp.name) / "sbx")
            self.assertEqual(pctl.sandboxed(["docker", "compose", "config"], src), "{}")
        finally:
            pctl.run, _os.geteuid, pctl.can_drop_privileges = saved
            _os.environ.pop("PAAS_SANDBOX_DIR", None)
        cmd = seen[0]
        self.assertEqual(cmd[:2], ["systemd-run", "--wait"])
        for prop in ("User=65534", "Group=65534", "NoNewPrivileges=yes", "PrivateNetwork=yes", "MemoryMax=256M"):
            self.assertIn(prop, cmd)
        self.assertNotIn("setpriv", cmd)
        self.assertEqual(cmd[-3:], ["docker", "compose", "config"])

    def test_capability_parsing(self):
        full, broker = "CapEff:\t000001ffffffffff\n", "CapEff:\t000001fffffffe3f\n"   # broker: no SETUID/SETGID
        self.assertTrue(pctl.can_drop_privileges(0, full))
        self.assertFalse(pctl.can_drop_privileges(0, broker))
        self.assertTrue(pctl.can_drop_privileges(1000, broker))           # not root: nothing to drop
        self.assertFalse(pctl.can_drop_privileges(0, "Name:\tx\n"))         # unknown: assume it cannot

    def test_unprivileged_reads_only(self):
        pctl.can_drop_privileges = lambda *a: False
        self.assertEqual(pctl.drift_cached(self.ctx, 120), {"issues": [], "pending": True})
        self.assertEqual(self.calls, 0)
        self.assertFalse((self.ctx.run / "cache" / "drift.json").exists())
        pctl.can_drop_privileges = lambda *a: True                          # the metrics timer computes it
        self.assertEqual(len(pctl.drift_cached(self.ctx, 300)["issues"]), 1)
        self.assertEqual(self.calls, 1)
        pctl.can_drop_privileges = lambda *a: False                         # the broker now sees that result
        self.assertEqual(len(pctl.drift_cached(self.ctx, 0)["issues"]), 1)
        self.assertEqual(self.calls, 1)


class TestDriftSwitchedOff(unittest.TestCase):
    """An environment switched off in Git (enabled = false) is in sync when nothing runs there, drift when it does."""

    def _drift(self, active):
        names = ("desired_targets", "build_spec", "all_active", "routes_table", "live_routing", "render_caddy", "canonical",
                 "containers", "read_json")
        saved = {n: getattr(pctl, n) for n in names}
        with tempfile.TemporaryDirectory() as t:
            repo = Path(t) / "repo"; repo.mkdir()
            ctx = type("C", (), {"repo": repo, "state": Path(t), "active": staticmethod(lambda a, e: active.get((a, e))),
                                 "release_dir": staticmethod(lambda a, e, r: Path(t))})()
            try:
                pctl.desired_targets = lambda ctx, repo, errors=None: [("shop", "staging", None), ("shop", "production", None)]
                pctl.build_spec = lambda ctx, a, e: {"release": "r1", "env_config": {"enabled": e != "staging"}}
                pctl.all_active = lambda ctx: sorted(active)
                pctl.routes_table, pctl.live_routing = (lambda ctx: {}), (lambda ctx: None)
                pctl.render_caddy, pctl.canonical = (lambda ctx, r, live=None: {}), (lambda x: "{}")
                pctl.containers, pctl.read_json = (lambda labels: []), (lambda p: {})
                return pctl.drift(ctx)["issues"]
            finally:
                for n, v in saved.items():
                    setattr(pctl, n, v)

    def test_switched_off_and_stopped_is_in_sync(self):
        self.assertEqual(self._drift({("shop", "production"): {"release": "r1"}}), [])

    def test_switched_off_but_running_is_drift(self):
        issues = self._drift({("shop", "production"): {"release": "r1"}, ("shop", "staging"): {"release": "r0"}})
        self.assertEqual(len([i for i in issues if i.startswith("shop/staging: switched off in Git")]), 1)
        self.assertFalse([i for i in issues if "orphan" in i])

    def test_plan_skips_a_switched_off_env_like_reconcile(self):
        saved = {n: getattr(pctl, n) for n in ("desired_targets", "build_spec")}
        try:
            pctl.desired_targets = lambda ctx, repo, errors=None: [("shop", "staging", None), ("shop", "production", None)]
            pctl.build_spec = lambda ctx, a, e: {"release": "r1", "env_config": {"enabled": e != "staging"}}
            ctx = type("C", (), {"repo": Path("/nonexistent"), "active": staticmethod(lambda a, e: {"release": "r1"} if e == "production" else None)})()
            items = {(i["app"], i["env"]): i for i in pctl.cmd_plan_data(ctx, None, None)["items"]}
        finally:
            for n, v in saved.items():
                setattr(pctl, n, v)
        self.assertEqual(items[("shop", "staging")]["action"], "none")
        self.assertIn("switched off", items[("shop", "staging")]["skipped"])
        self.assertEqual(items[("shop", "production")]["action"], "none")


class TestAuditWithoutFirewallAccess(unittest.TestCase):
    """Without CAP_NET_ADMIN `ufw status` prints nothing: that must never become 'firewall inactive'."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ctx = type("C", (), {"run": Path(self.tmp.name)})()
        self._audit, self._can = pctl.audit, pctl.can_read_firewall
        self.calls = 0

        def fake_audit(ctx, emit=True):
            self.calls += 1
            return {"findings": [], "ok": True}
        pctl.audit = fake_audit

    def tearDown(self):
        pctl.audit, pctl.can_read_firewall = self._audit, self._can
        self.tmp.cleanup()

    def test_capability(self):
        broker, full = "CapEff:\t000000000000002f\n", "CapEff:\t000001ffffffffff\n"   # the real broker's set
        self.assertFalse(pctl.can_read_firewall(0, broker))
        self.assertTrue(pctl.can_read_firewall(0, full))
        self.assertFalse(pctl.can_read_firewall(1000, full))               # ufw status needs root
        self.assertFalse(pctl.can_drop_privileges(0, broker))

    def test_unprivileged_reads_only(self):
        pctl.can_read_firewall = lambda *a: False
        self.assertEqual(pctl.audit_cached(self.ctx, 60), {"findings": [], "pending": True})
        self.assertEqual(self.calls, 0)
        self.assertFalse((self.ctx.run / "cache" / "audit.json").exists())
        pctl.can_read_firewall = lambda *a: True
        self.assertTrue(pctl.audit_cached(self.ctx, 600)["ok"])
        pctl.can_read_firewall = lambda *a: False
        self.assertTrue(pctl.audit_cached(self.ctx, 60)["ok"])
        self.assertEqual(self.calls, 1)


class TestWatchPath(unittest.TestCase):
    def test_watch_path_is_a_plain_path(self):
        for ok in ("/", "/branding/logo.svg", "/media/a-b_c.webp", "/x%20y"):
            self.assertTrue(pctl.WATCH_PATH_RE.fullmatch(ok), ok)
        for bad in ("logo.svg", "/a b", "/x?y=1", "/x#y", "http://e/x", "/" + "a" * 300):
            self.assertFalse(pctl.WATCH_PATH_RE.fullmatch(bad), bad)


class TestPlaneFrontDoor(Base):
    """A data plane's public name reaches only its allowed paths, through the gateway's fixed public address."""
    def setUp(self):
        super().setUp()
        import sys
        sys.path.insert(0, str(ROOT / "pctl"))
        self.ctx.p["allowed_domains"] = ["poc.test", "shop.test"]

    def plane(self, name="shopdb", host="api.shop.test", comps=("auth", "rest", "storage", "gw", "tls"), paths=None):
        d = self.ctx.state / "services" / name
        d.mkdir(parents=True, exist_ok=True)
        svc = {"name": name, "kind": "supabase", "network": f"paas-svc-{name}", "subnet": "172.30.252.0/24",
               "components": list(comps), "public": {"host": host, "paths": paths, "subnet": "172.30.249.0/24"}}
        (d / "service.json").write_text(json.dumps(svc))

    def plane_handlers(self, cfg, host):
        out = []
        for srv in cfg["apps"]["http"]["servers"].values():
            for r in srv["routes"]:
                m = (r.get("match") or [{}])[0]
                if m.get("host") == [host]:
                    out.append((m.get("path"), r["handle"][-1]))
        return out

    def test_allowed_paths_proxy_to_the_public_gateway_and_everything_else_is_refused(self):
        self.plane()
        hs = self.plane_handlers(pctl.render_caddy(self.ctx, {}), "api.shop.test")
        self.assertEqual([p for p, _ in hs], [["/auth/v1/admin*"],
                                              ["/auth/v1/*", "/storage/v1/object/public/*", "/storage/v1/object/sign/*",
                                               "/storage/v1/object/upload/sign/*"], None])
        self.assertEqual(hs[0][1]["status_code"], 404)
        self.assertEqual(hs[1][1]["upstreams"], [{"dial": "172.30.249.13:8000"}])
        self.assertEqual(hs[2][1]["status_code"], 404)              # the host's own fallback: never an app route

    def test_plane_routes_come_before_wildcard_app_routes(self):
        self.plane()
        routes = {"a/production": {"hosts": ["*.shop.test"], "upstream": "a-1:80", "release": "r1"}}
        rs = [r for srv in pctl.render_caddy(self.ctx, routes)["apps"]["http"]["servers"].values() for r in srv["routes"]]
        hosts = [(r.get("match") or [{}])[0].get("host") for r in rs]
        self.assertLess(hosts.index(["api.shop.test"]), hosts.index(["*.shop.test"]))

    def test_names_outside_allowed_domains_or_claimed_by_an_app_are_not_served(self):
        self.plane(host="api.other.test")
        self.assertEqual(pctl.plane_routes(self.ctx), [])
        self.plane(host="api.shop.test")
        routes = {"a/production": {"hosts": ["api.shop.test"], "upstream": "a-1:80", "release": "r1"}}
        hs = self.plane_handlers(pctl.render_caddy(self.ctx, routes), "api.shop.test")
        self.assertEqual(len(hs), 1)                                 # the app's own route only
        self.assertIn("upstreams", hs[0][1])
        self.assertEqual(hs[0][1]["upstreams"], [{"dial": "a-1:80"}])

    def test_a_stopped_plane_answers_503_on_its_name(self):
        self.plane()
        d = self.ctx.state / "services" / "shopdb" / "service.json"
        svc = json.loads(d.read_text())
        svc["stopped"] = {"ts": "2026-12-08T00:00:00Z", "by": "cli"}
        d.write_text(json.dumps(svc))
        self.assertTrue(pctl.plane_routes(self.ctx)[0]["stopped"])
        hs = self.plane_handlers(pctl.render_caddy(self.ctx, {}), "api.shop.test")
        self.assertEqual(len(hs), 1)
        self.assertEqual(hs[0][1]["status_code"], 503)

    def test_no_gateway_or_no_public_subnet_means_no_route(self):
        self.plane(comps=("auth", "rest", "tls"))
        self.assertEqual(pctl.plane_routes(self.ctx), [])

    def test_read_only_data_api(self):
        self.plane(paths=["auth", "rest-read"])
        pr = pctl.plane_routes(self.ctx)[0]
        self.assertEqual((pr["allow"], pr["read"]), (["/auth/v1/"], ["/rest/v1/"]))
        rs = [r for srv in pctl.render_caddy(self.ctx, {})["apps"]["http"]["servers"].values() for r in srv["routes"]
              if (r.get("match") or [{}])[0].get("host") == ["api.shop.test"]]
        ro = [r for r in rs if (r["match"][0].get("path") == ["/rest/v1/*"])]
        self.assertEqual(ro[0]["match"][0]["method"], ["GET", "HEAD"])
        self.assertIn("upstreams", ro[0]["handle"][-1])
        self.assertEqual(ro[1]["handle"][-1]["status_code"], 405)            # POST, PATCH, DELETE: refused
        self.assertLess(rs.index(ro[1]), len(rs) - 1)                        # before the host's 404 fallback
        self.plane(paths=["rest", "rest-read"])                              # the full set wins
        self.assertEqual(pctl.plane_routes(self.ctx)[0]["read"], [])

    def test_wider_path_sets_are_explicit(self):
        self.plane(paths=["auth", "rest"])
        allow = pctl.plane_routes(self.ctx)[0]["allow"]
        self.assertEqual(allow, ["/auth/v1/", "/rest/v1/"])
