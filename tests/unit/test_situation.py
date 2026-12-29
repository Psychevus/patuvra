import contextlib
import shutil
import sqlite3
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import situation as S  # noqa: E402

NOW = 1_800_000_000.0
H = 3600.0


def iso(t):
    return S.iso(t)


def facts(**kw):
    f = {
        "boot": {"booted_at": NOW - 10 * S.DAY, "kernel": "6.8.0-151-generic", "reboot_required": False},
        "net": {"families": {"4": True, "6": True},
                "deps": [{"host": "github.com", "why": "GitOps", "families": ["4"]},
                         {"host": "registry-1.docker.io", "why": "images", "families": ["4", "6"]},
                         {"host": "r2.cloudflarestorage.com", "why": "off-site backups", "families": ["4", "6"]}]},
        "tunnel": True, "proxy": True,
        "reconcile": {"paused": False, "remote": True},
        "backup": {"off_server": True, "keys_escrowed": True, "last_run_ok": True,
                   "drill": {"ok": True, "ts": iso(NOW - 2 * S.DAY)}, "verdict": "Yes"},
        "services": [{"name": "main", "kind": "postgres", "running": True,
                      "last_drill": {"ok": True, "ts": iso(NOW - 3 * S.DAY)}}],
        "apps": [{"app": "shop", "env": "production", "release": "abcdef0123", "hosts": ["shop.example"],
                  "healthy": True, "bindings": ["main"]},
                 {"app": "docs", "env": "production", "release": "1234567890", "hosts": ["docs.example"],
                  "healthy": True, "bindings": []}],
        "disk": {"used_pct": 40.0},
        "access": {"password_login": True, "keys": 1},
        "events": [], "packages": [], "findings": [],
    }
    f.update(kw)
    return f


DPKG = """2026-11-20 06:10:01 startup archives unpack
2026-11-20 06:10:02 upgrade linux-image-6.8.0-151-generic:amd64 6.8.0-150.150 6.8.0-151.151
2026-11-20 06:10:03 status installed linux-image-6.8.0-151-generic:amd64 6.8.0-151.151
2026-11-20 06:10:04 upgrade grub-pc:amd64 2.12-1ubuntu7.2 2.12-1ubuntu7.3
2026-11-20 06:10:05 upgrade libc6:amd64 2.39-0ubuntu8.5 2.39-0ubuntu8.6
2026-11-20 09:00:00 install docker-ce:amd64 <none> 5:29.1.0-1
""".splitlines()


class Ledger(unittest.TestCase):
    def test_dpkg_lines_become_records_and_apt_runs_fold(self):
        recs = S.parse_dpkg(DPKG)
        self.assertEqual([r["pkg"] for r in recs], ["linux-image-6.8.0-151-generic", "grub-pc", "libc6", "docker-ce"])
        runs = S.fold_packages(recs)
        self.assertEqual(len(runs), 2, "two apt runs three hours apart")
        self.assertEqual(runs[0]["nodes"], ["host:boot", "host:os"])
        self.assertIn("3 packages upgraded", runs[0]["title"])
        self.assertIn("grub-pc 2.12-1ubuntu7.3", runs[0]["title"])
        self.assertEqual(runs[1]["nodes"], ["host:docker"])
        self.assertIn("1 package installed", runs[1]["title"])

    def test_package_nodes(self):
        for pkg, node in [("linux-modules-6.8.0-151-generic", "host:boot"), ("grub-common", "host:boot"),
                          ("systemd", "host:boot"), ("containerd.io", "host:docker"), ("openssh-server", "access:ssh"),
                          ("ufw", "net:host"), ("restic", "plat:backups"), ("curl", "host:os")]:
            self.assertEqual(S.pkg_node(pkg), node, pkg)

    def test_events_map_to_nodes_and_churn_folds(self):
        ev = [{"ts": iso(NOW - 50 * 60 + i * 60), "event": "deploy.succeeded", "app": "shop", "env": "production",
               "release": f"r{i}xxxxxxxx"} for i in range(3)]
        ev.append({"ts": iso(NOW - 10 * 60), "event": "network.changed", "stack": "dual-stack",
                   "changes": ["IPv6: {'gateway': 'a', 'host_route': False} -> {'gateway': 'a', 'host_route': True}"]})
        ev.append({"ts": iso(NOW - 5 * 60), "event": "network.degraded", "kind": "x", "title": "y"})  # a signal
        led = S.fold_churn(S.event_changes(ev))
        self.assertEqual(len(led), 2)
        self.assertEqual(led[0]["title"], "shop/production deployed r2xxxxxx (×3)")
        self.assertEqual(led[1]["title"], "network changed: IPv6 host_route")
        self.assertEqual(led[1]["nodes"], ["net:host"])


class Graph(unittest.TestCase):
    def test_losing_ipv4_cuts_github_only_and_waits_for_the_next_deploy(self):
        g = S.graph(facts())
        now = S.impact(g, {"net:v4"})
        self.assertIn("ext:github.com", now)
        self.assertNotIn("edge:tunnel", now, "the tunnel still has IPv6")
        self.assertNotIn("app:shop/production", now)
        later = S.impact(g, {"net:v4"}, ("serving", "on_deploy"))
        self.assertIn("plat:reconcile", later)
        self.assertIn("app:shop/production", later, "deploys need GitHub")

    def test_losing_both_families_takes_public_apps_down_now(self):
        g = S.graph(facts())
        now = S.impact(g, {"net:v4", "net:v6"})
        self.assertIn("edge:tunnel", now)
        self.assertIn("app:shop/production", now)
        self.assertIn("app:docs/production", now)

    def test_a_database_takes_its_app_down_but_not_the_other(self):
        g = S.graph(facts())
        now = S.impact(g, {"svc:main"})
        self.assertEqual(now, {"app:shop/production"})

    def test_causes_rank_upstream_changes_nearest_first(self):
        f = facts(events=[
            {"ts": iso(NOW - 20 * 60), "event": "deploy.succeeded", "app": "shop", "env": "production", "release": "r9"},
            {"ts": iso(NOW - 15 * 60), "event": "deploy.succeeded", "app": "docs", "env": "production", "release": "d1"},
        ], packages=S.parse_dpkg(["2026-01-15 00:00:00 upgrade docker-ce:amd64 1 2"]))
        f["packages"][0]["ts"] = NOW - 2 * H
        led = S.fold_packages(f["packages"]) + S.event_changes(f["events"])
        g = S.graph(f)
        sus = S.causes(g, led, "app:shop/production", NOW)
        self.assertEqual(sus[0]["title"], "shop/production deployed r9")
        self.assertIn("host:docker", sus[1]["nodes"])
        self.assertNotIn("docs/production deployed d1", [c["title"] for c in sus], "not upstream of shop")


class ProofsAndTripwires(unittest.TestCase):
    def build(self, **kw):
        return S.build(facts(**kw), now=NOW)

    def test_a_server_without_apps_does_not_claim_to_serve(self):
        s = self.build(apps=[])
        self.assertTrue(s["headline"].startswith("Ready for a first app"), s["headline"])

    def test_healthy_platform_is_quiet(self):
        s = self.build()
        self.assertEqual(s["affected"], [])
        self.assertTrue(s["headline"].startswith("Serving normally."))
        ids = [t["id"] for t in s["next"]]
        self.assertEqual(ids, ["only-v4"], "only the single-family note remains")
        reboot = next(r for r in s["recover"] if r["id"] == "reboot")
        self.assertEqual(reboot["debt"], 0)

    def test_kernel_and_grub_upgraded_since_boot_is_reboot_debt(self):
        pk = S.parse_dpkg(DPKG[:5])
        for r in pk:
            r["ts"] = NOW - 2 * S.DAY
        s = self.build(packages=pk, boot={"booted_at": NOW - 10 * S.DAY, "reboot_required": True,
                                          "reboot_pkgs": ["linux-image-6.8.0-151-generic"]})
        reboot = next(r for r in s["recover"] if r["id"] == "reboot")
        self.assertEqual(reboot["debt"], 1)
        self.assertIn("10 days", reboot["verdict"])
        t = next(t for t in s["next"] if t["id"] == "kernel-unbooted")
        self.assertEqual(t["trigger"], "reboot")
        self.assertIn("shop/production", t["consequence"])

    def test_restore_proof_goes_stale_with_deploys_of_its_apps(self):
        ev = [{"ts": iso(NOW - S.DAY + i * H), "event": "deploy.succeeded", "app": "shop", "env": "production",
               "release": f"r{i}"} for i in range(0, 8, 2)]   # 2 h apart: not folded
        s = self.build(events=ev)
        r = next(r for r in s["recover"] if r["id"] == "restore:main")
        self.assertEqual(r["debt"], 4)
        self.assertIn("may have changed the schema", r["verdict"])
        self.assertIn("drill-main", [t["id"] for t in s["next"]])

    def test_local_backups_and_unescrowed_keys_are_the_main_risk(self):
        s = self.build(backup={"off_server": False, "keys_escrowed": False, "last_run_ok": True, "verdict": "Not yet"})
        self.assertEqual([t["id"] for t in s["next"]][:2], ["backups-local", "keys-local"])
        self.assertIn("backups exist only on this server", s["headline"])
        self.assertEqual(s["actions"][0]["because"], "Backups exist only on this server")

    def test_down_app_is_explained_by_the_deploy_before_it(self):
        f = facts(events=[{"ts": iso(NOW - 600), "event": "deploy.succeeded", "app": "shop", "env": "production",
                           "release": "badbadbad"}])
        f["apps"][0]["healthy"] = False
        s = S.build(f, now=NOW)
        self.assertEqual(s["affected"][0]["label"], "shop/production")
        self.assertIn("shop/production deployed badbadba", s["headline"])
        self.assertIn("10 min before", s["headline"])
        self.assertTrue(s["actions"][0]["do"].startswith("look at shop/production"))

    def test_watched_site_down_is_named_without_blaming_this_server(self):
        s = self.build(watched=[{"host": "www.example.org", "ok": False,
                                 "problems": ["www.example.org answers HTTP 402: the hosting provider disabled this deployment"]}],
                       events=[{"ts": iso(NOW - 600), "event": "deploy.succeeded", "app": "shop", "env": "production", "release": "r1"}])
        self.assertTrue(s["headline"].startswith("This server is serving normally. Watched elsewhere: 1 site down"))
        self.assertEqual(s["affected"][0]["suspects"], [], "a deploy here is never blamed for a site hosted elsewhere")
        self.assertEqual(s["actions"][0]["do"], "restore www.example.org where it is hosted")
        self.assertIn("HTTP 402", s["actions"][0]["because"], "the reason is shown once, as the because")

    def test_every_down_site_gets_an_action_grouped_by_what_fixes_it(self):
        s = self.build(watched=[
            {"host": "app.example.org", "ok": False, "problems": ["app.example.org answers HTTP 402: the hosting provider disabled this deployment"]},
            {"host": "www.example.org", "ok": False, "problems": ["www.example.org answers HTTP 402: the hosting provider disabled this deployment"]},
            {"host": "example.org", "ok": False, "problems": ["example.org does not resolve (no record): visitors get a DNS error"]}])
        dos = [a["do"] for a in s["actions"]]
        self.assertIn("restore app.example.org and www.example.org where they are hosted", dos)
        self.assertIn("give example.org a DNS record where its DNS is managed", dos)
        self.assertEqual(sum("example.org" in d for d in dos), 2, "one action per kind of problem, not per host")

    def test_an_owners_plan_replaces_the_generic_advice_for_a_site(self):
        plan = "host it on this server (the old provider is not coming back)"
        s = self.build(watched=[
            {"host": "app.example.org", "ok": False, "plan": plan,
             "problems": ["app.example.org answers HTTP 402: the hosting provider disabled this deployment"]},
            {"host": "example.org", "ok": False, "plan": plan, "problems": ["example.org does not resolve (no record)"]},
            {"host": "shop.example.net", "ok": False, "problems": ["shop.example.net answers HTTP 503"]}])
        dos = [a["do"] for a in s["actions"]]
        self.assertEqual(dos[0], plan)
        self.assertEqual(s["actions"][0]["because"], "app.example.org and example.org are down; this is your plan for them")
        self.assertNotIn("give example.org a DNS record where its DNS is managed", dos, "the plan covers it")
        self.assertFalse(any("restore app.example.org" in d for d in dos), "never the advice the owner decided against")
        self.assertIn("restore shop.example.net where it is hosted", dos, "a site without a plan keeps the generic action")

    def test_suspects_are_graded_and_the_rest_cleared(self):
        f = facts(events=[{"ts": iso(NOW - 600), "event": "deploy.succeeded", "app": "shop", "env": "production", "release": "bad"},
                          {"ts": iso(NOW - 300), "event": "deploy.succeeded", "app": "docs", "env": "production", "release": "ok"}])
        f["apps"][0]["healthy"] = False
        a = S.build(f, now=NOW)["affected"][0]
        self.assertEqual(a["suspects"][0]["confidence"], "high")
        self.assertEqual(a["cleared"]["count"], 1)
        self.assertEqual(a["cleared"]["examples"], ["docs/production deployed ok"])

    def test_down_without_upstream_change_points_outside(self):
        f = facts()
        f["net"]["families"]["6"] = False
        s = S.build(f, now=NOW)
        a = next(a for a in s["affected"] if a["label"] == "IPv6")
        self.assertEqual(a["suspects"], [])
        self.assertIn("look outside", s["headline"])

    def test_one_way_in(self):
        s = self.build(access={"password_login": True, "keys": 0})
        self.assertIn("access-one-path", [t["id"] for t in s["next"]])

    def test_disk_fill_eta(self):
        def trip(**d):
            s = self.build(disk={"used_pct": 72.0, "limit_pct": 85, "slope_per_day": 12e9, "days_to_full": 4.3, "days_to_limit": 1.3, "confidence": "medium", **d})
            return next((t for t in s["next"] if t["id"] == "disk-fill"), None)
        t = trip()
        self.assertEqual((t["trigger"], t["severity"]), ("in about 4 days", "medium"))
        self.assertIn("72% used, growing 12.0 GB/day: 85% in about 1 day (medium confidence)", t["why"])
        self.assertEqual(trip(confidence="high")["severity"], "high")
        self.assertEqual(trip(confidence="low")["severity"], "low")
        self.assertEqual(trip(days_to_limit=20.0, days_to_full=30.0)["severity"], "low")
        self.assertIsNone(trip(days_to_full=90.0))
        self.assertIsNone(trip(days_to_full=None, days_to_limit=None))

    def test_situation_and_the_doctor_say_the_same_of_the_disk(self):
        """A server that was cleaned up in the middle of the week: Situation drew its line across the cleanup and said 14 days while
        the doctor said one."""
        import intel
        import overview
        import pctl
        import samples
        total = shutil.disk_usage("/").total
        with tempfile.TemporaryDirectory() as t:
            ctx = types.SimpleNamespace(state=Path(t) / "state", metrics_dir=Path(t))
            before = [(NOW - 7 * 86400 + i * 3600, total * (0.5 + 0.0009 * i)) for i in range(70)]            # grows, is cleaned up, grows on
            after = [(before[-1][0] + (i + 1) * 3600, total * (0.3 + 0.0040 * i)) for i in range(98)]
            with contextlib.closing(sqlite3.connect(Path(t) / "metrics.db")) as db:
                db.execute("CREATE TABLE samples (ts INTEGER, scope TEXT, key TEXT, value REAL)")
                db.executemany("INSERT INTO samples VALUES (?, 'host', 'disk_used', ?)", before + after)
                db.commit()
            f: dict = {}
            S._disk(ctx, NOW, f)
            with mock.patch.object(pctl, "now", lambda: NOW):
                cap = overview.capacity(pctl, ctx, {"host": {"memory_budget": 0, "committed_app_memory": 0, "mem_available": 1, "mem_total": 1}})
        self.assertEqual({k: f["disk"][k] for k in cap["forecast"]["disk_used"]}, cap["forecast"]["disk_used"])
        self.assertLess(f["disk"]["days_to_limit"], f["disk"]["days_to_full"])
        said = intel._capacity(cap)[0]
        trip = next(x for x in self.build(disk={"used_pct": 69.0, **f["disk"]})["next"] if x["id"] == "disk-fill")
        self.assertEqual(said["severity"], trip["severity"])
        self.assertIn("The disk will be 85% full in about 2 days", said["title"])
        self.assertIn("85% in about 2 days", trip["why"])
        self.assertIn(f"nothing is left {trip['trigger']}", " ".join(said["observations"]))

    def test_what_if_names_what_keeps_serving(self):
        s = self.build()
        gh = next(w for w in s["what_if"] if w["id"] == "github")
        self.assertEqual(gh["stops_now"], [])
        self.assertIn("Reconciliation (GitOps)", gh["waits"])
        self.assertEqual(gh["keeps_serving"], ["docs/production", "shop/production"])
        cf = next(w for w in s["what_if"] if w["id"] == "cloudflare")
        self.assertIn("shop/production", cf["stops_now"])
        self.assertIn("Backups", cf["stops_now"], "off-site backups ride on R2")


class ReviewRegressions(unittest.TestCase):
    """Each case is a defect found by an adversarial review of 0.10.0 before release."""

    def ev(self, event, t, **kw):
        return {"ts": iso(t), "event": event, **kw}

    def test_a_down_app_leads_the_headline_over_a_down_address_family(self):
        f = facts(apps=[dict(facts()["apps"][0], healthy=False), facts()["apps"][1]],
                  net=dict(facts()["net"], families={"4": True, "6": False}))
        d = S.build(f, NOW)
        self.assertTrue(d["headline"].startswith("shop/production"), d["headline"])
        self.assertIn("IPv6", d["headline"], "both failures are named")

    def test_a_closed_way_out_says_nothing_about_who_comes_in(self):
        """Up to 0.26 a probe that could not reach the outside read "IPv4 is down, taking down SSH access", on the screen of
        somebody who had come in over SSH."""
        one = S.build(facts(net=dict(facts()["net"], families={"4": True}, outbound={"4": False})), NOW)
        self.assertTrue(one["headline"].startswith("Outbound HTTPS over IPv4 is down"), one["headline"])
        out = next(a for a in one["affected"] if a["node"] == "out:v4")
        self.assertEqual([n for n in out["takes_down"] if n in ("SSH access", "Cloudflare Tunnel", "shop/production")], [])
        self.assertIn("github.com", out["takes_down"])
        self.assertNotIn("net:v4", [a["node"] for a in one["affected"]])
        # the tunnel is asked itself: connected is connected; when it is down too, the way out is named as the reason
        both = dict(facts()["net"], outbound={"4": False, "6": False})
        self.assertNotIn("shop/production", S.build(facts(net=both), NOW)["headline"])
        d = S.build(facts(net=both, tunnel=False), NOW)
        self.assertTrue(d["headline"].startswith("Outbound HTTPS over IPv4 and Outbound HTTPS over IPv6 are down, taking down docs/production"), d["headline"])
        lost = next(w for w in one["what_if"] if w["id"] == "ipv4")
        self.assertIn("SSH access", lost["stops_now"])
        self.assertFalse([x for x in lost["stops_now"] if x.startswith("Outbound")], lost)

    def test_failures_combine_both_families_down_take_the_tunnel_and_apps(self):
        d = S.build(facts(net=dict(facts()["net"], families={"4": False, "6": False})), NOW)
        self.assertIn("IPv4 and IPv6 are down, taking down docs/production, shop/production", d["headline"])
        v4 = next(a for a in d["affected"] if a["node"] == "net:v4")
        self.assertIn("Cloudflare Tunnel", v4["takes_down"], "neither family alone takes the tunnel; together they do")
        ipv4 = S.what_if(S.graph(facts(net=dict(facts()["net"], families={"4": True, "6": False}))))
        lost4 = next(w for w in ipv4 if w["id"] == "ipv4")
        self.assertIn("shop/production", lost4["stops_now"], "IPv6 already down: losing IPv4 stops the apps")
        self.assertNotIn("shop/production", lost4["keeps_serving"])

    def test_keeps_serving_never_lists_an_app_that_is_already_down(self):
        g = S.graph(facts(apps=[dict(facts()["apps"][0], healthy=False), facts()["apps"][1]]))
        for w in S.what_if(g):
            self.assertNotIn("shop/production", w["keeps_serving"], w["id"])

    def test_degraded_does_not_propagate(self):
        d = S.build(facts(disk={"used_pct": 92.0}), NOW)
        disk = next(a for a in d["affected"] if a["node"] == "host:disk")
        self.assertEqual(disk["takes_down"], [])
        self.assertIn("Container engine", disk["at_risk"])
        self.assertTrue(d["headline"].startswith("Serving, with Disk degraded (92% used)"), d["headline"])

    def test_docker_down_is_an_outage_not_serving_normally(self):
        f = facts(docker=False, apps=[dict(a, healthy=None) for a in facts()["apps"]], unread=["app state"])
        d = S.build(f, NOW)
        self.assertTrue(d["headline"].startswith("Container engine is down"), d["headline"])
        self.assertIn("shop/production", d["headline"])
        self.assertIn("app state", d["caveats"])

    def test_an_environment_nothing_serves_yet_is_named_and_is_no_outage(self):
        said = "nothing serves: release 0123456789ab failed at health: DATABASE_URL is not set"
        d = S.build(facts(not_serving=[{"app": "blog", "env": "production", "said": said}]), NOW)
        self.assertTrue(d["headline"].startswith(f"Serving, with blog/production not live ({said})"), d["headline"])
        row = next(a for a in d["affected"] if a["label"] == "blog/production")
        self.assertEqual((row["state"], row["detail"], row["suspects"], row["takes_down"]), ("not live", said, [], []))
        import cmd_apps
        text = cmd_apps._human_situation(d)
        self.assertIn(f"  blog/production is not live\n    {said}\n", text)
        self.assertNotIn("no recorded change upstream", text)

    def test_a_server_without_samples_yet_has_a_disk(self):
        """Its first minute, or one that is installed and not set up: the briefing said that the disk could not be read."""
        with tempfile.TemporaryDirectory() as t:
            ctx, f = types.SimpleNamespace(state=Path(t) / "state", metrics_dir=Path(t) / "metrics"), {}
            S._disk(ctx, NOW, f)
            self.assertEqual(list(f["disk"]), ["used_pct"])
            ctx.metrics_dir.mkdir()
            (ctx.metrics_dir / "metrics.db").write_bytes(b"no database, " * 100)
            with self.assertRaises(sqlite3.DatabaseError):                       # one that is there and of no use is still said
                S._disk(ctx, NOW, f)
            (ctx.metrics_dir / "metrics.db").unlink()
            with contextlib.closing(sqlite3.connect(ctx.metrics_dir / "metrics.db")) as db:
                db.execute("CREATE TABLE samples (ts INTEGER, scope TEXT, key TEXT, value REAL)")
                db.executemany("INSERT INTO samples VALUES (?, 'host', 'disk_used', ?)", [(NOW - 3 * 86400 + i * 3600, 1e9 + i * 1e6) for i in range(72)])
                db.commit()
            S._disk(ctx, NOW, f)
            self.assertAlmostEqual(f["disk"]["slope_per_day"], 24e6, delta=1e3)
            self.assertGreater(f["disk"]["days_to_full"], 0)

    def test_what_status_says_reaches_the_briefing(self):
        def health(**st):
            import tempfile
            from pathlib import Path
            # the other parts have nothing to read here; as Bridge, which keeps no note of a part that failed
            with tempfile.TemporaryDirectory() as td, mock.patch.dict("os.environ", {"PAAS_SANDBOXED": "1"}):
                ctx = types.SimpleNamespace(state=Path(td), run=Path(td), p={})
                p = types.SimpleNamespace(
                    read_events=lambda c, n: [], read_json=lambda path, d=None: d, log=lambda *a, **kw: None,
                    status=lambda c: {"apps": [{"app": "shop", "env": "production", "release": "ab" * 8, **st.pop("app", {})}],
                                      "proxy": True, **st})
                f = S.collect(p, ctx)
                return f["apps"][0]["healthy"], "app state" in f["unread"], f["not_serving"]
        up = {"name": "x", "state": "running", "health": "healthy"}
        self.assertEqual(health(app={"containers": [up]}), (True, False, []))
        self.assertEqual(health(app={"containers": []}), (False, False, []), "every container is gone: that is down, not healthy")
        self.assertEqual(health(app={"containers": []}, docker=False), (None, True, []), "nobody could look")
        self.assertEqual(health(app={"containers": [up]}, not_serving=[{"app": "blog", "env": "production", "said": "s", "state": "rejected"}]),
                         (True, False, [{"app": "blog", "env": "production", "said": "s"}]))

    def test_a_persons_rollback_and_an_undone_deploy_say_what_they_were(self):
        rid = "abcdef0123456789"
        said = [c["title"] for c in S.event_changes([
            {"ts": iso(NOW - 60), "event": "deploy.succeeded", "app": "shop", "env": "production", "release": rid,
             "reason": "rollback:manual"},
            {"ts": iso(NOW - 50), "event": "deploy.succeeded", "app": "shop", "env": "production", "release": rid, "reason": "deploy"},
            {"ts": iso(NOW - 40), "event": "deploy.recovered", "app": "shop", "env": "production", "release": rid,
             "outcome": "undone", "action": "x"},
            {"ts": iso(NOW - 30), "event": "deploy.recovered", "app": "shop", "env": "production", "release": rid,
             "action": "shop/production: rolled back interrupted deploy of abcdef012345 (phase starting)"},
            {"ts": iso(NOW - 20), "event": "deploy.recovered", "app": "shop", "env": "production", "release": rid,
             "action": "shop/production: completed interrupted switch to healthy abcdef012345"}])]
        self.assertEqual(said, ["shop/production went back to abcdef01", "shop/production deployed abcdef01",
                                "shop/production: an interrupted deploy of abcdef01 was undone",
                                "shop/production: an interrupted deploy of abcdef01 was undone",
                                "shop/production: an interrupted deploy of abcdef01 was finished"])

    def test_folded_churn_neither_hides_nor_misplaces_proof_debt(self):
        drill = NOW - 30 * H
        evs = [self.ev("deploy.succeeded", NOW - 40 * H + i * 50 * 60, app="shop", env="production", release=f"r{i:07d}")
               for i in range(24)]          # 24 deploys 50 min apart, straddling the drill
        f = facts(events=evs, services=[dict(facts()["services"][0], last_drill={"ok": True, "ts": iso(drill)})])
        d = S.build(f, NOW)
        rp = next(r for r in d["recover"] if r["id"] == "restore:main")
        after = sum(1 for e in evs if S.ts(e["ts"]) > drill)
        self.assertEqual(rp["debt"], after)
        self.assertIn("drill-main", [t["id"] for t in d["next"]])
        self.assertTrue(all(c["count"] <= 2 for c in d["changed"]), "a fold spans at most an hour from its first entry")

    def test_recovery_only_edges_never_make_a_suspect(self):
        f = facts(apps=[dict(facts()["apps"][0], healthy=False), facts()["apps"][1]],
                  events=[self.ev("recovery.kit_created", NOW - 2 * H)],
                  packages=[{"ts": NOW - H, "action": "upgrade", "pkg": "restic", "from": "1", "to": "2"}])
        d = S.build(f, NOW)
        shop = next(a for a in d["affected"] if a["node"] == "app:shop/production")
        self.assertEqual([s for s in shop["suspects"] if s["confidence"] != "low"], [], shop["suspects"])

    def test_a_kernel_upgrade_counts_only_once_it_has_booted(self):
        pk = [{"ts": NOW - 5 * H, "action": "upgrade", "pkg": "linux-image-6.8.0-152-generic", "from": "a", "to": "b"}]
        down = [dict(facts()["apps"][0], healthy=False), facts()["apps"][1]]
        before_boot = S.build(facts(apps=down, packages=pk, boot={"booted_at": NOW - 2 * H}), NOW)
        unbooted = S.build(facts(apps=down, packages=pk, boot={"booted_at": NOW - 10 * S.DAY}), NOW)
        sus = lambda d: next(a for a in d["affected"] if a["node"] == "app:shop/production")["suspects"]  # noqa: E731
        self.assertTrue(sus(before_boot) and "package" in sus(before_boot)[0]["title"])
        self.assertTrue(all(s["confidence"] == "low" for s in sus(unbooted)))

    def test_onset_comes_from_the_failure_event(self):
        evs = [self.ev("deploy.succeeded", NOW - 75 * H, app="shop", env="production", release="aaaaaaaa"),
               self.ev("watchdog.giveup", NOW - 74 * H, app="shop", env="production")]
        d = S.build(facts(apps=[dict(facts()["apps"][0], healthy=False), facts()["apps"][1]], events=evs), NOW)
        shop = next(a for a in d["affected"] if a["node"] == "app:shop/production")
        self.assertEqual(shop["since"], iso(NOW - 74 * H))
        self.assertEqual(shop["suspects"][0]["confidence"], "high", "the deploy one hour before the onset")

    def test_missing_backup_facts_are_unknown_not_a_high_risk(self):
        f = facts(unread=["backup state"]); f.pop("backup")
        d = S.build(f, NOW)
        ids = [t["id"] for t in d["next"]]
        self.assertNotIn("backups-local", ids); self.assertNotIn("keys-local", ids)
        self.assertIn("backup-unknown", ids)

    def test_bad_inputs_do_not_crash(self):
        self.assertEqual(S.parse_dpkg(["2026-02-30 10:00:00 upgrade x:amd64 1 2"]), [])
        self.assertIsNotNone(S.iso(S.ts(int(NOW * 1000))), "millisecond epochs are understood")
        self.assertIsNone(S.iso(1e300))
        S.graph(facts(net=dict(facts()["net"], deps=[{"why": "no host"}, "junk"])))
        import gzip, tempfile, os
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "dpkg.log.2.gz")
            with open(bad, "wb") as fh:
                fh.write(gzip.compress(b"2026-11-20 06:10:02 upgrade a 1 2\n")[:20])
            S.read_dpkg(0, paths=(bad,))

    def test_a_high_finding_degrades_a_running_app(self):
        d = S.build(facts(findings=[{"severity": "high", "title": "crash loop", "subject": "shop/production"}]), NOW)
        shop = next(a for a in d["affected"] if a["node"] == "app:shop/production")
        self.assertEqual(shop["state"], "degraded")
        self.assertNotIn("is ok", " ".join(a["because"] for a in d["actions"]))

    def test_paused_jobs_are_named_by_job(self):
        ch = S.event_changes([self.ev("automation.paused", NOW, job="backup", reason="x"),
                              self.ev("automation.paused", NOW, job="reconcile", reason="x")])
        self.assertEqual([(c["title"], c["nodes"]) for c in ch],
                         [("automatic backups paused", ["plat:backups"]), ("automatic reconciliation paused", ["plat:reconcile"])])

    def test_temporary_services_are_one_line_and_never_hide_debt(self):
        evs = []
        for k in range(3):        # three benchmark services, 7 minutes each, 20 minutes apart
            evs += [self.ev("service.created", NOW - 3 * H + k * 1200, service="bench"),
                    self.ev("service.deleted", NOW - 3 * H + k * 1200 + 420, service="bench")]
        evs.append(self.ev("service.created", NOW - H, service="kept"))
        d = S.build(facts(events=evs), NOW)
        titles = [c["title"] for c in d["changed"]]
        self.assertEqual(titles, ["service kept created", "temporary service bench (lived 7 min) (×3)"])
        self.assertEqual(d["changed_total"], 4)
        quick = S.build(facts(events=[self.ev("service.created", NOW - 100, service="t1"),
                                      self.ev("service.deleted", NOW - 80, service="t1")]), NOW)
        self.assertEqual(quick["changed"][0]["title"], "temporary service t1 (lived under a minute)")

    def test_boot_path_is_known_but_never_a_to_do(self):
        f = facts(boot=dict(facts()["boot"], findings=[{"severity": "low", "title": "Bootloader: boots, but updates do not reach it",
                                                         "detail": "x", "next": "leave it as is (it boots)"}]))
        d = S.build(f, NOW)
        self.assertIn("boot-path", [t["id"] for t in d["next"]])
        self.assertNotIn("leave it as is (it boots)", [a["do"] for a in d["actions"]])

    def test_only_watched_sites_down_is_not_an_outage(self):
        d = S.build(facts(watched=[{"host": "elsewhere.example", "ok": False, "problems": ["HTTP 402"]}]), NOW)
        self.assertTrue(d["headline"].startswith("This server is serving normally."), d["headline"])


if __name__ == "__main__":
    unittest.main()
