"""Stateful services: pure logic (pctl/services.py)."""
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from svcrec import full  # noqa: E402
import services as S  # noqa: E402


class Sizing(unittest.TestCase):
    def test_postgres_fits_its_budget(self):
        for mem in (96, 160, 256, 1024):
            c = S.pg_settings(mem)
            shared = int(c["shared_buffers"][:-2]); work = int(c["work_mem"][:-2]); conns = int(c["max_connections"])
            self.assertLessEqual(shared + work * conns, mem, f"{mem} MB: shared + work*connections must fit")
            self.assertIn("pg_stat_statements", c["shared_preload_libraries"])
            self.assertEqual(c["password_encryption"], "scram-sha-256")

    def test_superuser_never_logs_in_over_the_network(self):
        lines = [l.split() for l in S.PG_HBA.splitlines() if l and not l.startswith("#")]
        first_host = next(l for l in lines if l[0] == "host")
        self.assertEqual((first_host[2], first_host[4]), ("postgres", "reject"))   # before any allow rule
        self.assertNotIn("trust", [l[-1] for l in lines if l[0] == "host"])


class Bindings(unittest.TestCase):
    def test_environment_scoped_least_privilege(self):
        b, bad = S.parse_bindings({"DATABASE_URL": {"service": "main", "database": "shop"}}, "shop", "staging", False)
        self.assertEqual(bad, [])
        self.assertEqual((b["DATABASE_URL"]["database"], b["DATABASE_URL"]["role"]), ("shop_staging", "shop_staging"))
        self.assertEqual(b["DATABASE_URL"]["inject"], "file")

    def test_invalid_bindings_are_violations(self):
        _, bad = S.parse_bindings({"db": {"service": "main"}, "X": {"service": "../etc"}, "Y": {"service": "m", "inject": "argv"}},
                                  "a", "production", False)
        self.assertEqual(len(bad), 3)

    def test_an_app_name_with_a_dash_can_bind(self):
        b, bad = S.parse_bindings({"PLANE": {"service": "media-prod", "kind": "supabase", "outputs": {"url": "SUPABASE_URL"}}},
                                  "shop-media", "production", False)
        self.assertEqual(bad, [])
        self.assertEqual((b["PLANE"]["database"], b["PLANE"]["role"]), ("shop_media_production", "shop_media_production"))
        _, bad = S.parse_bindings({"DB": {"service": "main", "database": "shop-media"}}, "shop", "production", False)
        self.assertEqual(len(bad), 1)            # an explicit name is still checked as written

    def test_previews_never_get_the_apps_bindings(self):
        paas = {"bindings": {"DATABASE_URL": {"service": "main", "kind": "postgres"}}}
        self.assertEqual(S.effective_bindings(paas, {"preview": True}), ({}, []))
        own = {"DATABASE_URL": {"service": "main", "kind": "postgres"}}
        self.assertEqual(S.effective_bindings(paas, {"preview": True, "bindings": own}), (own, []))
        self.assertEqual(S.effective_bindings(paas, {"preview": False}), (paas["bindings"], []))
        out, bad = S.parse_bindings({"CACHE_URL": {"service": "main", "kind": "valkey"}}, "a", "pr-7", True)
        self.assertEqual(out, {})
        self.assertIn('a preview binds a database or a bucket only (kind = "postgres", "mariadb" or "s3")', bad[0])

    def test_how_the_address_begins(self):
        """SQLAlchemy takes no `postgres://`; an app that turns that one into something else itself goes on doing so (R14-361)."""
        def one(**more):
            out, bad = S.parse_bindings({"DB": {"service": "main", **more}}, "a", "production", False)
            return out["DB"], bad
        plain, new = one()[0], one(kind="postgres", scheme="postgresql")[0]
        self.assertNotIn("scheme", plain)                             # the ids of the releases that are there stay the same
        url = S.connection_url("postgres", "10.0.0.10", "a_p", "pw", "a_p")
        self.assertEqual((S.begins_with(url, plain), S.begins_with(url, {**plain, "scheme": "postgres"})), (url, url))
        self.assertEqual(S.begins_with(url, new), "postgresql://a_p:pw@10.0.0.10:5432/a_p?sslmode=disable")
        self.assertEqual(S.begins_with("redis://a:b@10.0.0.10:6379/0", {"scheme": "postgresql"}), "redis://a:b@10.0.0.10:6379/0")
        for wrong in ({"kind": "postgres", "scheme": "mysql"}, {"kind": "supabase", "scheme": "mysql"}, {"kind": "mariadb", "scheme": "postgresql"}, {"scheme": "mongodb"}, {"scheme": 1}, {"scheme": ["postgresql"]}, {"kind": "valkey", "scheme": "postgresql"}):
            self.assertIn("scheme is how the address", one(**wrong)[1][0], wrong)

    def test_a_release_gets_the_address_that_its_binding_asks_for(self):
        with tempfile.TemporaryDirectory() as d:
            ctx = mock.Mock()
            cred = Path(d) / "main" / "roles"
            cred.mkdir(parents=True)
            (cred / "a_production.age").write_text("")
            bound, bad = S.parse_bindings({"NEW": {"service": "main", "scheme": "postgresql", "inject": "env"}, "OLD": {"service": "main"}}, "a", "production", False)
            with mock.patch.object(S, "secret_dir", lambda c: Path(d)), mock.patch.object(S, "_open", lambda *a: "pw\n"), \
                    mock.patch.object(S, "load", lambda c, n: {"kind": "postgres", "ip": "10.0.0.10", "name": n}):
                files, envs = S.binding_secrets(mock.Mock(), ctx, bound)
        self.assertEqual((bad, files, envs), ([], {"OLD": "postgres://a_production:pw@10.0.0.10:5432/a_production?sslmode=disable"},
                                              {"NEW": "postgresql://a_production:pw@10.0.0.10:5432/a_production?sslmode=disable"}))

    def test_urls_and_acl(self):
        self.assertEqual(S.connection_url("postgres", "10.0.0.10", "a_p", "pw", "a_p"),
                         "postgres://a_p:pw@10.0.0.10:5432/a_p?sslmode=disable")
        acl = S.valkey_acl({"paas-admin": "x", "a_p": "y"})
        self.assertTrue(acl.startswith("user default off"))
        self.assertIn("-@dangerous", [l for l in acl.splitlines() if l.startswith("user a_p")][0])
        self.assertNotIn(" y", acl)                                   # passwords only as sha256

    def test_subnets_come_from_the_top_and_skip_used(self):
        self.assertEqual(S.pick_subnet({"172.30.255.0/24"}), "172.30.254.0/24")

    def test_drill_tolerance(self):
        self.assertTrue(S.counts_match(20000, 20000))
        self.assertTrue(S.counts_match(20000, 20300))                 # within 2% on a busy database
        self.assertFalse(S.counts_match(20000, 19000))
        self.assertFalse(S.counts_match(5, None))


class Findings(unittest.TestCase):
    def test_explained_insights(self):
        f = S.pg_findings({"connections": {"used": 19, "max": 20, "idle_in_tx": 4}, "cache_hit": 0.8, "reads": 50000,
                           "seq_heavy": [{"table": "public.orders", "seq_scan": 30, "idx_scan": 0, "rows": 20000}]})
        titles = [x["title"] for x in f]
        self.assertIn("Connections almost exhausted", titles)
        self.assertIn("Missing index? public.orders", titles)
        self.assertTrue(all(x["why"] and x["action"] for x in f))
        self.assertEqual([x["severity"] for x in f if x["title"] == "Connections almost exhausted"], ["high"])


class IndexIntelligence(unittest.TestCase):
    def test_suggests_the_filtered_column_weighted_by_time(self):
        qs = [{"query": "SELECT sum(cents) FROM invoices WHERE customer = $1", "calls": 65, "total_ms": 44},
              {"query": "SELECT * FROM public.invoices i WHERE i.issued > $1", "calls": 3, "total_ms": 9},
              {"query": "SELECT * FROM customers WHERE id = $1", "calls": 900, "total_ms": 500}]
        s = S.index_suggestion("public.invoices", qs)
        self.assertEqual((s["column"], s["calls"]), ("customer", 65))
        self.assertEqual(s["sql"], "CREATE INDEX CONCURRENTLY ON public.invoices (customer);")
        self.assertIsNone(S.index_suggestion("public.orders", qs))
        f = S.pg_findings({"seq_heavy": [{"table": "public.invoices", "seq_scan": 65, "idx_scan": 0, "rows": 40000, "suggestion": s}]})
        self.assertEqual(f[0]["title"], "Missing index? public.invoices (customer)")
        self.assertTrue(f[0]["action"].startswith("CREATE INDEX CONCURRENTLY ON public.invoices (customer);"))


class Registry(unittest.TestCase):
    def test_retired_services_are_invisible(self):
        with tempfile.TemporaryDirectory() as t:
            class Ctx:
                state = Path(t)
            for n in ("main", ".retired-old-1"):
                (Path(t) / "services" / n).mkdir(parents=True)
                (Path(t) / "services" / n / "service.json").write_text(json.dumps(full({"name": n})))
            self.assertEqual([s["name"] for s in S.all_services(Ctx)], ["main"])


class Resize(unittest.TestCase):
    """resize moves the engine's limit in place: lower only with twice its peak to spare, higher only within budget."""
    def _setup(self, t, peak_mb, committed_gb=6.0):
        import pctl as P_
        svc = {"name": "shop-stg", "kind": "supabase", "memory": "900m", "container": "paas-svc-shop-stg",
               "components": ["auth", "rest", "gw", "tls"]}
        (Path(t) / "services" / "shop-stg").mkdir(parents=True)
        (Path(t) / "services" / "shop-stg" / "service.json").write_text(json.dumps(full(svc)))
        events = []

        class Ctx:
            state = Path(t)
            p = {"memory_budget": "9g"}

            @staticmethod
            def event(kind, **kv):
                events.append((kind, kv))

        class P:
            ran = []
            parse_size, fmt_bytes, PctlError = staticmethod(P_.parse_size), staticmethod(P_.fmt_bytes), P_.PctlError

            def run(self, a, check=True, **k):
                self.ran.append(a)

            def committed_memory(self, ctx):
                return int(committed_gb * 2**30)

            flocked = staticmethod(P_.flocked)

            def write_atomic(self, path, text, mode=0o600):
                Path(path).write_text(text)
        S.container_peak = lambda p, c: None if peak_mb is None else peak_mb * 2**20
        return P(), Ctx, events

    def setUp(self):
        self._peak = S.container_peak
        self.addCleanup(lambda: setattr(S, "container_peak", self._peak))

    def test_lowered_in_place_with_room_to_spare(self):
        with tempfile.TemporaryDirectory() as t:
            p, ctx, events = self._setup(t, peak_mb=111)
            out = S.resize(p, ctx, "shop-stg", "640m")
            self.assertEqual(out["engine_mb"], 304)                 # 640 minus Auth, Data API, gateway and TLS
            self.assertFalse(out["restarted"])
            self.assertEqual(p.ran, [["docker", "update", "--memory", str(304 * 2**20), "--memory-swap", str(304 * 2**20),
                                      "paas-svc-shop-stg"]])
            self.assertEqual(S.load(ctx, "shop-stg")["memory"], "640m")
            self.assertEqual(events[0][0], "service.resized")
            self.assertEqual(out["settings_at_next_start"]["shared_buffers"], "76MB")

    def test_refusals_touch_nothing(self):
        for peak, memory, why in ((200, "640m", "twice"), (None, "640m", "unknown"), (111, "600m", "at least 640m")):
            with self.subTest(memory=memory, peak=peak), tempfile.TemporaryDirectory() as t:
                p, ctx, _ = self._setup(t, peak_mb=peak)
                with self.assertRaisesRegex(S.ServiceError, why):
                    S.resize(p, ctx, "shop-stg", memory)
                self.assertEqual(p.ran, [])
                self.assertEqual(S.load(ctx, "shop-stg")["memory"], "900m")

    def test_raising_is_admitted_against_the_budget(self):
        with tempfile.TemporaryDirectory() as t:
            p, ctx, _ = self._setup(t, peak_mb=111, committed_gb=8.6)
            with self.assertRaisesRegex(S.ServiceError, "budget"):
                S.resize(p, ctx, "shop-stg", "1500m")
            self.assertEqual(p.ran, [])


class StopStart(unittest.TestCase):
    """stop keeps a service stopped on purpose: backup first, memory back to the budget, start admits it again."""
    def _setup(self, t, bound=(), running=True, committed_gb=6.0, backup_ok=True):
        import pctl as P_
        svc = {"name": "shop-stg", "kind": "postgres", "memory": "640m", "container": "paas-svc-shop-stg",
               "version": "17", "ip": "172.30.9.10"}
        (Path(t) / "services" / "shop-stg").mkdir(parents=True)
        (Path(t) / "services" / "shop-stg" / "service.json").write_text(json.dumps(full(svc)))
        events, calls = [], []

        class Ctx:
            state = Path(t)
            p = {"memory_budget": "9g"}

            @staticmethod
            def event(kind, **kv):
                events.append((kind, kv))

        class P:
            parse_size, fmt_bytes, PctlError = staticmethod(P_.parse_size), staticmethod(P_.fmt_bytes), P_.PctlError
            iso = staticmethod(lambda: "2026-12-04T11:00:00Z")
            fenced_now = staticmethod(lambda ctx: None)

            def run(self, a, check=True, **k):
                calls.append(a)
                class R:
                    returncode, stdout = 0, "true" if a[:2] == ["docker", "inspect"] and "{{.State.Running}}" in a else \
                        "healthy" if a[:2] == ["docker", "inspect"] else "running healthy 0" if "{{.State.Status}}" in " ".join(a) else ""
                return R()

            def container_running(self, name):
                return running

            def committed_memory(self, ctx):
                return int(committed_gb * 2**30)

            flocked = staticmethod(P_.flocked)

            def write_atomic(self, path, text, mode=0o600):
                Path(path).write_text(text)
        self._saved = (S.bound_apps, S.backup, S.single_writer_check)
        S.bound_apps = lambda ctx, name, p: list(bound)

        def fake_backup(p, ctx, name):
            if not backup_ok:
                raise S.ServiceError("restic: repository locked")
            calls.append(["backup", name])
            cur = S.load(ctx, name); cur["last_backup"] = {"ts": "2026-12-04T10:59:00Z", "ok": True}; S.save(p, ctx, cur)
            return {"ts": "2026-12-04T10:59:00Z"}
        S.backup = fake_backup
        S.single_writer_check = lambda p, svc: None
        return P(), Ctx, events, calls

    def tearDown(self):
        if hasattr(self, "_saved"):
            S.bound_apps, S.backup, S.single_writer_check = self._saved

    def test_stop_backs_up_first_and_stays_stopped(self):
        with tempfile.TemporaryDirectory() as t:
            p, ctx, events, calls = self._setup(t)
            out = S.stop(p, ctx, "shop-stg", who="ops")
            self.assertEqual(calls[0], ["backup", "shop-stg"])                       # the backup comes before the stop
            self.assertIn(["docker", "stop", "-t", "120", "paas-svc-shop-stg"], calls)
            svc = S.load(ctx, "shop-stg")
            self.assertEqual(svc["stopped"], {"ts": "2026-12-04T11:00:00Z", "by": "ops"})
            self.assertEqual(svc["last_backup"]["ts"], "2026-12-04T10:59:00Z")       # the backup's record survives
            self.assertEqual((out["backup"], out["memory_freed"]), ("2026-12-04T10:59:00Z", "640m"))
            self.assertEqual(events[-1][0], "service.stopped")

    def test_a_fenced_server_starts_no_database(self):
        """It would write beside the server that took over, until the next check stops it."""
        with tempfile.TemporaryDirectory() as t:
            p, ctx, _, calls = self._setup(t)
            S.stop(p, ctx, "shop-stg")
            calls.clear()
            p.fenced_now = lambda ctx: {"why": "the standby took over"}
            with self.assertRaisesRegex(S.ServiceError, "fenced .the standby took over.: it starts nothing"):
                S.start(p, ctx, "shop-stg", wait=2)
            self.assertEqual(calls, [])

    def test_stop_refused_while_an_app_uses_it_or_without_a_backup(self):
        with tempfile.TemporaryDirectory() as t:
            p, ctx, _, calls = self._setup(t, bound=["shop/staging"])
            with self.assertRaisesRegex(S.ServiceError, "in use by shop/staging"):
                S.stop(p, ctx, "shop-stg")
            self.assertFalse([c for c in calls if c[:2] == ["docker", "stop"]])
        self.tearDown()
        with tempfile.TemporaryDirectory() as t:
            p, ctx, _, calls = self._setup(t, backup_ok=False)
            with self.assertRaisesRegex(S.ServiceError, "backup before stopping failed"):
                S.stop(p, ctx, "shop-stg")
            self.assertFalse([c for c in calls if c[:2] == ["docker", "stop"]])
            self.assertNotIn("stopped", S.load(ctx, "shop-stg"))

    def test_start_admits_against_the_budget_and_clears_the_mark(self):
        with tempfile.TemporaryDirectory() as t:
            p, ctx, events, _ = self._setup(t, committed_gb=8.6)                    # 8.6 GiB + 640 MiB > 9 GiB
            S.stop(p, ctx, "shop-stg")
            with self.assertRaisesRegex(S.ServiceError, "memory budget"):
                S.start(p, ctx, "shop-stg")
            self.assertIn("stopped", S.load(ctx, "shop-stg"))
        self.tearDown()
        with tempfile.TemporaryDirectory() as t:
            p, ctx, events, _ = self._setup(t, committed_gb=6.0)
            S.stop(p, ctx, "shop-stg")
            S.start(p, ctx, "shop-stg", wait=2)
            self.assertNotIn("stopped", S.load(ctx, "shop-stg"))
            self.assertEqual(events[-1][0], "service.started")

    def test_start_after_an_uninstall_that_kept_the_data_makes_the_network_again(self):
        """`host/uninstall.sh` removes the containers and their networks and keeps the volumes: docker run then had no
        network to join, and an installation on kept data could not start its services (OPX-7)."""
        with tempfile.TemporaryDirectory() as t:
            p, ctx, _, calls = self._setup(t)
            svc, run = S.load(ctx, "shop-stg"), p.run

            def gone(a, check=True, **k):
                r = run(a, check, **k)
                missing = a[:3] == ["docker", "network", "inspect"] or (a[:2] == ["docker", "inspect"] and "{{.State.Running}}" in a)
                return type("R", (), {"returncode": int(missing), "stdout": r.stdout})()
            p.run = gone
            with mock.patch.object(S, "run_args", lambda *a: ["docker", "run", "engine"]):
                S.start(p, ctx, "shop-stg", wait=2)
            made = next(i for i, c in enumerate(calls) if c[:3] == ["docker", "network", "create"])
            self.assertLess(made, calls.index(["docker", "run", "engine"]))
            self.assertIn(svc["network"], calls[made])
            self.assertIn("--internal", calls[made])

    def test_an_app_that_has_the_engines_address_makes_way_for_its_start(self):
        """R14-258: Docker gave it away while the engine was stopped, also when that one is made anew."""
        for there in (True, False):
            with self.subTest(there=there), tempfile.TemporaryDirectory() as t:
                p, ctx, _, calls = self._setup(t)
                svc, run = S.load(ctx, "shop-stg"), p.run

                def docker(a, check=True, **k):
                    r = run(a, check, **k)
                    stopped = a[:2] == ["docker", "inspect"] and "{{.State.Running}}" in a
                    out = json.dumps([{"Containers": {"1": {"Name": "blog-web-1", "IPv4Address": svc["ip"] + "/24"}}}]) if a[:3] == ["docker", "network", "inspect"] else \
                        ("false" if there else "") if stopped else r.stdout
                    return type("R", (), {"returncode": int(stopped and not there), "stdout": out, "stderr": ""})()
                p.run = docker
                with mock.patch.object(S, "run_args", lambda *a: ["docker", "run", "engine"]):
                    S.start(p, ctx, "shop-stg", wait=2)
                did = [c[1:] for c in calls if c[:3] in (["docker", "network", "disconnect"], ["docker", "network", "connect"]) or c[1] in ("start", "run")]
                self.assertEqual(did, [["network", "disconnect", svc["network"], "blog-web-1"], ["start", svc["container"]] if there else ["run", "engine"],
                                       ["network", "connect", svc["network"], "blog-web-1"]])

    def test_a_stopped_service_reserves_no_memory(self):
        import pctl as P_
        saved = (S.all_services, P_.all_active)
        S.all_services = lambda ctx: [{"memory": "640m"}, {"memory": "720m", "stopped": {"ts": "x"}}]
        P_.all_active = lambda ctx: []
        try:
            self.assertEqual(P_.committed_memory(None), 640 << 20)
        finally:
            S.all_services, P_.all_active = saved

    def test_health_reports_stopped_not_down(self):
        with tempfile.TemporaryDirectory() as t:
            p, ctx, _, _ = self._setup(t)
            S.stop(p, ctx, "shop-stg")
            p.run = lambda a, check=True, **k: type("R", (), {"returncode": 0, "stdout": "exited unhealthy 0"})()
            h = S.health(p, ctx, "shop-stg")
            self.assertEqual([f["severity"] for f in h["findings"]], ["info"])
            self.assertIn("stopped on purpose", h["findings"][0]["title"])
            self.assertEqual(h["findings"][0]["action"], "pctl service start shop-stg")


class PlaneReset(unittest.TestCase):
    """reset empties a plane for the final import; it must refuse anything that could lose data in use."""
    def _ctx(self, t, svc):
        class Ctx:
            state = Path(t)
        (Path(t) / "services" / svc["name"]).mkdir(parents=True)
        (Path(t) / "services" / svc["name"] / "service.json").write_text(json.dumps(full(svc)))
        return Ctx

    def test_refusals_come_before_anything_is_touched(self):
        class P:
            ran = []

            def run(self, *a, **k):
                self.ran.append(a)

            def all_active(self, ctx):
                return [("shop", "production")]

            def read_json(self, path):
                return {"meta": {"bindings": {"DB": {"service": "shop-prod"}}}}

            def stored_spec(self, ctx, app, env, rid):         # root reads a stored release through the id check
                return self.read_json(None)
        with tempfile.TemporaryDirectory() as t:
            ctx = self._ctx(t, {"name": "cache", "kind": "valkey"})
            with self.assertRaisesRegex(S.ServiceError, "supabase"):
                S.reset(P(), ctx, "cache", "cache")
        with tempfile.TemporaryDirectory() as t:
            ctx = self._ctx(t, {"name": "shop-prod", "kind": "supabase", "container": "paas-svc-shop-prod"})
            ctx.active = lambda app, env: {"release": "r1"}
            ctx.release_dir = lambda app, env, r: Path(t)
            with self.assertRaisesRegex(S.ServiceError, "confirm"):
                S.reset(P(), ctx, "shop-prod", "shop")
            with self.assertRaisesRegex(S.ServiceError, "bound by shop/production"):
                S.reset(P(), ctx, "shop-prod", "shop-prod")
        self.assertEqual(P.ran, [])


class PlaneOwnership(unittest.TestCase):
    """A Supabase plane has one owner (the app environment holding a key to all of it); readers take only the
    public outputs, as a media host serving the owner's public buckets does."""
    PUB = {"url": "SUPABASE_URL"}
    PRIV = {"url": "SUPABASE_URL", "secret_key": "SUPABASE_SERVICE_ROLE_KEY"}

    def _run(self, bound_to, active_bindings, binding):
        """active_bindings: {(app, env): outputs} of active releases binding the plane."""
        with tempfile.TemporaryDirectory() as t:
            class Ctx:
                state = Path(t)
            Ctx.active = staticmethod(lambda app, env: {"release": f"{app}-{env}"})
            Ctx.release_dir = staticmethod(lambda app, env, r: Path(t) / "rel" / r)
            svc = {"name": "shop-prod", "kind": "supabase", **({"bound_to": {"scope": bound_to, "since": "t0"}} if bound_to else {})}
            S.save(P_, Ctx, full(svc))

            class P:
                write_atomic, flocked = staticmethod(P_.write_atomic), staticmethod(P_.flocked)
                iso = staticmethod(lambda: "t1")
                all_active = staticmethod(lambda ctx: list(active_bindings))
                read_json = staticmethod(lambda path: {"meta": {"bindings": {"DB": {
                    "service": "shop-prod", "role": "{}_{}".format(*path.parent.name.split("-", 1)),
                    "outputs": active_bindings[tuple(path.parent.name.split("-", 1))]}}}})
                # since 0.24 root reads a stored release only through the id check (R11-18): the same release here
                stored_spec = staticmethod(lambda ctx, app, env, rid: {"meta": {"bindings": {"DB": {
                    "service": "shop-prod", "role": f"{app}_{env}", "outputs": active_bindings[(app, env)]}}}})
            res = S.ensure_binding(P, Ctx, {"service": "shop-prod", "kind": "supabase", **binding})
            return res, S.load(Ctx, "shop-prod")

    def test_a_reader_never_takes_the_plane(self):
        _, svc = self._run("shop_production", {("shop", "production"): self.PRIV},
                           {"role": "media_production", "outputs": self.PUB})
        self.assertEqual(svc["bound_to"]["scope"], "shop_production")
        self.assertEqual(svc["readers"], ["media_production"])

    def test_a_second_owner_is_refused_while_the_first_holds_its_keys(self):
        with self.assertRaisesRegex(S.ServiceError, "already serves shop_production"):
            self._run("shop_production", {("shop", "production"): self.PRIV}, {"role": "other_production", "outputs": self.PRIV})

    def test_default_outputs_carry_the_secret_key(self):
        with self.assertRaisesRegex(S.ServiceError, "already serves"):
            self._run("shop_production", {("shop", "production"): None}, {"role": "other_production", "outputs": None})

    def test_an_owner_record_no_active_release_backs_is_replaced(self):
        # recorded by a release that only read the plane (or is gone): the app holding the keys becomes the owner
        _, svc = self._run("media_production", {("media", "production"): self.PUB},
                           {"role": "shop_production", "outputs": self.PRIV})
        self.assertEqual(svc["bound_to"], {"scope": "shop_production", "since": "t1"})

    def test_the_owner_keeps_its_since(self):
        _, svc = self._run("shop_production", {("shop", "production"): self.PRIV}, {"role": "shop_production", "outputs": self.PRIV})
        self.assertEqual(svc["bound_to"], {"scope": "shop_production", "since": "t0"})


class _PHelpers:
    flocked = staticmethod(__import__("pctl").flocked)

    @staticmethod
    def write_atomic(path, text):
        Path(path).write_text(text)


P_ = _PHelpers


class RecoveryProofs(unittest.TestCase):
    """The drill's evidence chain: exact content, schema, sequences, roles, app access. Counts alone never prove a restore."""
    want = {"data": {"public.a": "3:123", "public.b": "0:0"}, "sequences": {"public.a_id_seq": "3:t"},
            "schema": {"columns": "x", "indexes": "y"}}

    def test_identical_fingerprints(self):
        r = S.compare_fingerprints(self.want, json.loads(json.dumps(self.want)))
        self.assertTrue(r["content_identical"] and r["schema_identical"] and r["sequences_identical"])
        self.assertEqual((r["tables"], r["rows"]), (2, 3))

    def test_same_row_count_different_content_is_named(self):
        got = json.loads(json.dumps(self.want)); got["data"]["public.a"] = "3:999"       # same count, other rows
        r = S.compare_fingerprints(self.want, got)
        self.assertFalse(r["content_identical"])
        self.assertEqual(r["different_tables"], ["public.a"])

    def test_missing_extra_tables_schema_and_sequences(self):
        got = {"data": {"public.a": "3:123", "public.z": "1:1"}, "sequences": {}, "schema": {"columns": "x", "indexes": "OTHER"}}
        r = S.compare_fingerprints(self.want, got)
        self.assertEqual((r["missing_tables"], r["unexpected_tables"]), (["public.b"], ["public.z"]))
        self.assertEqual(r["different_schema_sections"], ["indexes"])
        self.assertEqual(r["different_sequences"], ["public.a_id_seq"])

    def test_sequences_behind_their_data_are_unsafe(self):
        self.assertEqual(S.sequences_behind({"s1": (10, 10), "s2": (12, 10), "s3": (None, None)}), [])
        self.assertEqual(S.sequences_behind({"s1": (9, 10), "s2": (None, 4)}), ["s1 at 9 < max 10", "s2 at unset < max 4"])

    def test_proof_levels(self):
        app = {"login": True, "read_every_table": True, "checks": [{"ok": True}]}
        full = {"ok": True, "checks": [{"database": "d", "proof": "content", "app": app}, {"check": "roles", "ok": True}]}
        self.assertEqual(S.proof_levels(full), ["restored", "bytes", "content", "schema", "sequences", "roles", "app-login", "app-checks"])
        old = {"ok": True, "checks": [{"database": "d", "proof": "counts"}]}                 # pre-fingerprint manifest
        self.assertEqual(S.proof_levels(old), ["restored", "bytes", "counts"])
        self.assertEqual(S.proof_levels({"ok": False, "checks": full["checks"]}), [])     # a failed drill proves nothing
        no_checks = {"ok": True, "checks": [{"database": "d", "proof": "content", "app": {**app, "checks": []}}]}
        self.assertNotIn("app-checks", S.proof_levels(no_checks))
        unreadable = {"ok": True, "checks": [{"database": "d", "proof": "content", "app": {**app, "read_every_table": False}}]}
        self.assertNotIn("app-login", S.proof_levels(unreadable))
        plane = lambda roles_equal: {"ok": True, "checks": [{"database": "postgres", "proof": "content", "format": "supabase",
                                     "inventory": {"counts_equal": True, "cron_jobs_equal": True, "roles_equal": roles_equal}}]}
        self.assertIn("roles", S.proof_levels(plane(True)))
        self.assertNotIn("roles", S.proof_levels(plane(None)))      # not recorded is not proven

    def test_a_section_measured_differently_is_unproven_not_different(self):
        now = S.pg_fp_definition()
        self.assertEqual(set(now["schema"]), set(S.PG_SCHEMA_SECTIONS))
        cmp = lambda: {"content_identical": True, "schema_identical": False, "different_schema_sections": ["constraints", "views"]}
        then = {**now, "schema": {**now["schema"], "constraints": "older"}}
        out = S.apply_comparability(cmp(), S.comparable(then, now))
        self.assertEqual(out["not_comparable_sections"], ["constraints"])
        self.assertEqual(out["different_schema_sections"], ["views"])      # a real difference stays one
        self.assertFalse(out["schema_identical"])                          # and nothing is proven by a changed measure
        same = S.apply_comparability({"content_identical": True, "schema_identical": True, "different_schema_sections": []},
                                     S.comparable(then, now))
        self.assertFalse(same["schema_identical"])                         # even when the numbers happen to agree
        legacy = S.apply_comparability(cmp(), S.comparable(None, now))
        self.assertIn("predates recorded fingerprint definitions", legacy["note"])
        self.assertFalse(legacy["schema_identical"])                       # legacy: still failed, only explained
        data = S.apply_comparability({"content_identical": True, "schema_identical": True}, S.comparable({**now, "data": "x"}, now))
        self.assertFalse(data["content_identical"])

    def test_app_checks_are_single_read_expressions(self):
        def refused(check):
            return any("checks must be" in b for b in S.parse_bindings({"DB": {"service": "main", "checks": [check]}}, "shop", "production", False)[1])
        for c in ("SELECT count(*) > 0 FROM orders", "with x as (select 1) select true from x"):
            self.assertFalse(refused(c), c)
        for c in ("DELETE FROM orders", "SELECT 1; DROP TABLE orders", "select " + "1" * 600, "", "UPDATE t SET a=1", 7):
            self.assertTrue(refused(c), c)

    def test_checks_in_bindings(self):
        b, bad = S.parse_bindings({"DATABASE_URL": {"service": "main", "checks": ["SELECT count(*) > 0 FROM users"]}},
                                  "shop", "production", False)
        self.assertEqual((bad, b["DATABASE_URL"]["checks"]), ([], ["SELECT count(*) > 0 FROM users"]))
        b, _ = S.parse_bindings({"DATABASE_URL": {"service": "main"}}, "shop", "production", False)
        self.assertNotIn("checks", b["DATABASE_URL"])                                     # undeclared: release id unchanged
        _, bad = S.parse_bindings({"DATABASE_URL": {"service": "main", "checks": ["DROP TABLE users"]}}, "shop", "production", False)
        self.assertEqual(len(bad), 1)
        _, bad = S.parse_bindings({"DATABASE_URL": {"service": "main", "checks": ["SELECT true"] * 11}}, "shop", "production", False)
        self.assertEqual(len(bad), 1)

    def test_planner_hints_never_touch_durability(self):
        s = S.pg_settings(1024, {"random_page_cost": "1.1", "synchronous_commit": "off", "full_page_writes": "off"})
        self.assertEqual(s.get("random_page_cost"), "1.1")
        self.assertNotIn("synchronous_commit", s)
        self.assertNotIn("full_page_writes", s)


if __name__ == "__main__":
    unittest.main()
