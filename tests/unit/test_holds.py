"""The one decision about what Git asks for (pctl/holds.py), over whole reconcile passes of an app with two
environments: an image goes to staging first (OPX-2); previews that are live stay (TST-01, TST-04)."""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import autodeploy  # noqa: E402
import desired  # noqa: E402
import holds  # noqa: E402
import asroot  # noqa: E402
import pctl  # noqa: E402

OLD, NEW, THIRD = (f"ghcr.io/acme/shop@sha256:{c * 64}" for c in "abc")
MANIFEST = """name = "shop"
route_service = "web"
port = 8080
health_path = "/"
[env.production]
hosts = ["shop.example.com"]
[env.staging]
hosts = ["staging.example.com"]
"""
DELIVERY = '\n[autodeploy]\nrepo = "https://github.com/Acme/shop.git"\nenvs = ["staging", "production"]\n'


class Server(unittest.TestCase):
    """The real reconcile, decision, drift and plan; deploy() is a stand-in that keeps the same records."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = Path(t.name)
        self.ctx = pctl.Ctx.__new__(pctl.Ctx)
        self.ctx.p = {"repo_url": "x", "auto_rollback_window": 600}
        self.ctx.policy = {}
        self.ctx.state, self.ctx.run, self.ctx.repo, self.ctx.git_home = self.dir / "state", self.dir / "run", self.dir / "repo", self.dir / "git"
        self.ctx.actor, self.ctx.conf_path, self.ctx.conf_was = None, self.dir / "platform.toml", None
        self.events: list[tuple] = []
        self.ctx.event = lambda kind, **kv: self.events.append((kind, kv))
        self.app = self.ctx.repo / "apps" / "shop"
        (self.app / "previews").mkdir(parents=True)
        (self.ctx.repo / ".git").mkdir()
        self.bad: set[str] = set()              # images whose containers never get healthy
        self.order: list[str] = []              # every deploy that was tried
        self.git(OLD)
        for name, new in {"sync_repo": lambda ctx: "0" * 40, "build_spec": self.build_spec, "deploy": self.deploy,
                          "recover": lambda ctx: [], "gc": lambda ctx: [], "destroy": self.destroy,
                          "stored_release_problems": lambda *a, **k: [], "check_policy": lambda *a, **k: [],
                          "containers": lambda *a, **k: [], "live_routing": lambda ctx: True, "with_addresses": lambda ctx, routes: routes,
                          "render_caddy": lambda *a, **k: "", "assess_risk": lambda *a, **k: {"level": "low"},
                          "log": lambda *a, **k: None}.items():
            p = mock.patch.object(pctl, name, new)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch("services.docker_away", lambda *a: None)         # not the Docker of the machine that runs the tests
        p.start()
        self.addCleanup(p.stop)

    def git(self, image: str, manifest: str = MANIFEST + DELIVERY, also: str = "") -> None:
        (self.app / "paas.toml").write_text(manifest)
        (self.app / "compose.yaml").write_text(f"services:\n  web:\n    image: {image}\n{also}")

    def build_spec(self, ctx, app, env, **_):
        text = (self.app / "compose.yaml").read_text() + (self.app / "paas.toml").read_text()
        image = text.split("image: ")[1].split("\n")[0]
        rid = hashlib.sha256(f"{env}\n{text}".encode()).hexdigest()
        return {"app": app, "env": env, "release": rid, "project": f"{app}-{env}-{rid[:12]}", "violations": [],
                "env_config": {"hosts": [f"{env}.example.com"], "memory": "256m", "cpus": "1"},
                "meta": {"route_service": "web", "port": 8080, "health_path": "/"},
                "compose": {"services": {"web": {"image": image}}}}

    def deploy(self, ctx, spec, source="", **_):
        app, env, rid = spec["app"], spec["env"], spec["release"]
        self.order.append(env)
        edir = ctx.env_dir(app, env)
        (edir / "failed").mkdir(parents=True, exist_ok=True)
        if spec["compose"]["services"]["web"]["image"] in self.bad:
            (edir / "failed" / rid).write_text(pctl.iso())
            raise pctl.PctlError(f"{app}/{env}: release {rid[:12]} failed at health")
        was = ctx.active(app, env) or {}
        d = ctx.release_dir(app, env, rid)
        d.mkdir(parents=True, exist_ok=True)
        (d / "spec.json").write_text(json.dumps(spec))
        (edir / "active.json").write_text(json.dumps({"release": rid, "since": pctl.iso(), "previous": was.get("release")}))
        return "unchanged" if was.get("release") == rid else "deployed"

    def destroy(self, ctx, app, env, purge_volumes=False):
        (ctx.env_dir(app, env) / "active.json").unlink()

    def serves(self, env: str) -> str | None:
        act = self.ctx.active("shop", env)
        return act and pctl.stored_spec(self.ctx, "shop", env, act["release"])["compose"]["services"]["web"]["image"]


class DeliveryOrder(Server):
    """OPX-2: autodeploy stopped at the staging environment that rejected the image, and reconcile, a minute later,
    ran it on production, its release command included."""

    def setUp(self):
        super().setUp()
        pctl.reconcile(self.ctx)
        self.assertEqual((self.serves("staging"), self.serves("production")), (OLD, OLD))
        self.order.clear()

    def test_an_image_staging_rejects_never_reaches_production(self):
        self.bad.add(NEW)
        self.git(NEW)
        for _ in range(5):
            summary = pctl.reconcile(self.ctx)
        self.assertEqual(self.order, ["staging"])
        self.assertEqual(self.serves("production"), OLD)
        self.assertRegex(next(x for x in summary["waiting"] if x.startswith("shop/production")), r"^shop/production@\w{12} \(waits for staging: staging rejected this image")
        dr = pctl.drift(self.ctx)["waiting"]["shop/production"]
        self.assertEqual((dr["kind"], dr["next"]), ("order", "pctl explain shop staging"))
        item = next(i for i in pctl.cmd_plan_data(self.ctx, None, None)["items"] if i["env"] == "production")
        self.assertEqual(item["action"], "none")
        import intel
        f = next(f for f in intel.doctor({"proxy": True, "apps": []}, {"findings": []}, pctl.drift(self.ctx), {}, {}, [], None)
                 if f["title"].startswith("shop/production"))
        said = " ".join(a["do"] if "do" in a else str(a) for a in f["actions"])
        self.assertIn("pctl explain shop staging", said)
        self.assertNotIn("pctl deploy shop production", said)           # the doctor never offers a rejected image

    def test_one_pass_takes_a_good_image_through_both(self):
        self.git(NEW)
        self.assertEqual(pctl.reconcile(self.ctx)["deployed"], ["shop/staging", "shop/production"])
        self.assertEqual(self.order, ["staging", "production"])

    def test_production_waits_while_staging_waits(self):
        """An approval, a canary, a retry after a registry that was away: staging does not serve it yet."""
        self.git(NEW)
        with mock.patch.object(pctl, "deploy", lambda ctx, spec, **k: self.order.append(spec["env"]) or "awaiting-approval"):
            s = pctl.reconcile(self.ctx)
        self.assertEqual((self.order, s["pending"]), (["staging"], ["shop/staging"]))
        self.assertIn("staging does not serve this image yet", s["waiting"][0])

    def test_after_staging_was_rolled_back_production_does_not_take_it(self):
        self.git(NEW)
        rid = self.build_spec(self.ctx, "shop", "staging")["release"]
        self.deploy(self.ctx, self.build_spec(self.ctx, "shop", "staging"))
        holds.leave(pctl, self.ctx, "shop", "staging", rid, "a" * 64, "manual")
        self.deploy(self.ctx, {**self.build_spec(self.ctx, "shop", "staging"), "release": "a" * 64,
                               "compose": {"services": {"web": {"image": OLD}}}})
        self.order.clear()
        s = pctl.reconcile(self.ctx)
        self.assertEqual(self.order, [])
        self.assertIn("staging was rolled back from this image", " ".join(s["waiting"]))

    def test_a_setting_or_a_hotfix_of_the_manifest_does_not_wait(self):
        self.bad.add(NEW)
        self.git(NEW)
        pctl.reconcile(self.ctx)
        self.git(OLD, (MANIFEST + DELIVERY).replace('hosts = ["shop.example.com"]', 'hosts = ["shop.example.com"]\nreplicas = 2'))
        self.assertIn("shop/production", pctl.reconcile(self.ctx)["deployed"])

    def test_a_second_service_with_its_own_image_does_not_wait(self):
        self.git(OLD, also="  mail:\n    image: ghcr.io/acme/mail@sha256:" + "d" * 64 + "\n")
        self.assertIn("shop/production", pctl.reconcile(self.ctx)["deployed"])

    def test_a_service_that_autodeploy_names_wrongly_neither_lifts_the_order_nor_stops_for_ever(self):
        wrong = (MANIFEST + DELIVERY).replace("[autodeploy]", '[autodeploy]\nservice = "wbe"')
        self.assertIn('service = "wbe"', wrong)
        self.destroy(self.ctx, "shop", "production")            # a first deploy has no image of its own to compare
        self.git(OLD, wrong)
        self.assertIn("shop/production", pctl.reconcile(self.ctx)["deployed"])
        self.bad.add(NEW)
        self.git(NEW, wrong)
        self.assertRegex(pctl.reconcile(self.ctx)["waiting"][0], "staging rejected this image")
        self.assertEqual(self.serves("production"), OLD)

    def test_without_autodeploy_there_is_no_order(self):
        self.bad.add(NEW)
        self.git(NEW, MANIFEST)
        pctl.reconcile(self.ctx)
        self.assertEqual(sorted(self.order), ["production", "staging"])

    def test_a_person_can_go_ahead(self):
        self.git(NEW)
        plan = {i["env"]: i["action"] for i in pctl.cmd_plan_data(self.ctx, "shop", "production", by_hand=True)["items"]}
        self.assertEqual(plan, {"production": "deploy"})

    def test_autodeploy_and_reconcile_agree_on_the_order(self):
        """The order comes from the same table autodeploy reads; its defaults are the same too."""
        for table in ({"envs": ["staging", "production"]}, {}, {"envs": ["production"]}):
            paas = {"route_service": "web", "env": {"production": {}, "staging": {}, "preview": {}}}
            cfg = autodeploy.validate("shop", {"repo": "https://github.com/Acme/shop.git", **table}, paas)
            with self.subTest(table):
                self.assertEqual(holds.order({**paas, "autodeploy": {"repo": "x", **table}})[0], cfg["envs"])


class Previews(Server):
    def setUp(self):
        super().setUp()
        self.git(OLD, MANIFEST + "[env.preview]\n")
        for n in (5, 6, 7, 8, 9):
            self.preview(n)
        pctl.reconcile(self.ctx)
        self.assertEqual(len(self.live()), 5)

    def preview(self, n: int, body: str = "") -> None:
        (self.app / "previews" / f"pr-{n}.toml").write_text(body or f'memory = "{100 + n}m"\n')

    def live(self) -> list[str]:
        return [e for _, e in pctl.all_active(self.ctx) if e.startswith("pr-")]

    def test_a_manifest_that_cannot_be_read_removes_nothing(self):
        """TST-01: one bad character in paas.toml, and every preview of the app was destroyed with its volumes."""
        good = (self.app / "paas.toml").read_text()
        for name, bad in {"paas.toml": good + "[env.production\n", "previews/pr-7.toml": "not toml ["}.items():
            with self.subTest(name):
                was = (self.app / name).read_text()
                (self.app / name).write_text(bad)
                s = pctl.reconcile(self.ctx)
                self.assertEqual((s["removed"], len(self.live())), ([], 5))
                self.assertTrue(s["failed"])
                (self.app / name).write_text(was)

    def test_none_ends_by_a_clock_nobody_has_confirmed(self):
        """R14-72: with the clock a year ahead every preview was past its time, and went with its volumes."""
        self.preview(6, 'memory = "106m"\nexpires = 2020-01-01T00:00:00Z\n')
        with mock.patch("clock.doubt", return_value="the clock went forward"):
            self.assertEqual((pctl.reconcile(self.ctx)["removed"], len(self.live())), ([], 5))
        self.assertEqual(pctl.reconcile(self.ctx)["removed"], ["shop/pr-6"])

    def test_the_limit_refuses_new_ones_and_never_a_live_one(self):
        """TST-04: pr-10 sorts before pr-9, so pr-9 lost its place, its containers and its volumes."""
        self.preview(10)
        s = pctl.reconcile(self.ctx)
        self.assertEqual((s["removed"], self.live()), ([], ["pr-5", "pr-6", "pr-7", "pr-8", "pr-9"]))
        self.assertRegex(s["failed"][0], r"^shop/pr-10: not deployed: 5 previews are the limit \(max_previews_per_app")
        (self.app / "previews" / "pr-5.toml").unlink()                      # its pull request was closed
        self.assertEqual(pctl.reconcile(self.ctx)["removed"], ["shop/pr-5"])
        pctl.reconcile(self.ctx)
        self.assertEqual(self.live(), ["pr-10", "pr-6", "pr-7", "pr-8", "pr-9"])

    def test_the_newest_pull_requests_get_the_free_places(self):
        for n in (5, 6, 7):
            (self.app / "previews" / f"pr-{n}.toml").unlink()
        for n in (3, 11, 12, 100):
            self.preview(n)
        pctl.reconcile(self.ctx)                                            # 5, 6 and 7 end in this pass
        self.assertEqual(self.live(), ["pr-100", "pr-11", "pr-12", "pr-8", "pr-9"])

    def test_an_expired_one_ends_and_takes_no_place(self):
        self.preview(5, 'memory = "105m"\nexpires = 2020-01-01T00:00:00Z\n')
        self.preview(10)
        s = pctl.reconcile(self.ctx)
        self.assertEqual((s["removed"], s["failed"]), (["shop/pr-5"], []))
        self.assertEqual(self.live(), ["pr-10", "pr-6", "pr-7", "pr-8", "pr-9"])

    def test_one_that_cannot_be_removed_is_told_and_tried_again(self):
        """The error was dropped, so its containers, hosts and data stayed for good and nobody was told (NEW-2)."""
        (self.app / "previews" / "pr-5.toml").unlink()
        with mock.patch.object(pctl, "destroy", side_effect=OSError("the engine did not answer")):
            s = pctl.reconcile(self.ctx)
            self.assertEqual(s["removed"], [])
            self.assertEqual(s["failed"], ["shop/pr-5: the preview is over and could not be removed: the engine did not answer"])
            s = pctl.reconcile(self.ctx)
            self.assertEqual((s["failed"], len(s["standing"])), ([], 1))
        self.assertEqual(pctl.reconcile(self.ctx)["removed"], ["shop/pr-5"])

    def test_the_environments_of_an_app_come_before_its_previews(self):
        got = [e for _, e, _ in pctl.desired_targets(self.ctx, self.ctx.repo)]
        self.assertEqual(got[:2], ["production", "staging"])


class TheRecord(Server):
    """hold.json: what is in it, and what happens to it."""
    A, B, C = "a" * 64, "b" * 64, "c" * 64

    def left(self):
        return holds.left(pctl, self.ctx, "shop", "production")

    def leave(self, rid, to, reason="manual"):
        return holds.leave(pctl, self.ctx, "shop", "production", rid, to, reason)

    def test_undo_gives_back_what_was_there(self):
        self.leave(self.A, self.B)
        was = self.left()
        self.leave(self.B, self.C)()
        self.assertEqual(self.left(), was)

    def test_going_back_to_a_release_lifts_its_hold(self):
        self.leave(self.A, self.B)
        self.leave(self.B, self.A)
        self.assertEqual(set(self.left()), {self.B})

    def test_the_newest_are_kept(self):
        with mock.patch.object(pctl, "iso", side_effect=(f"2026-01-01T00:00:{i:02}Z" for i in range(60))):
            for i in range(30):
                self.leave(f"{i:064x}", self.B)
        self.assertEqual(set(self.left()), {f"{i:064x}" for i in range(10, 30)})

    def test_a_hand_made_or_damaged_record_holds_everything(self):
        path = self.ctx.env_dir("shop", "production") / holds.FILE
        path.parent.mkdir(parents=True)
        for body in ("", "[]", '{"releases": []}', "{"):
            path.write_text(body)
            with self.subTest(body):
                spec = self.build_spec(self.ctx, "shop", "production")
                self.assertEqual(holds.decision(pctl, self.ctx, "shop", "production", spec)["kind"], "held")
                with self.assertRaises(pctl.PctlError):
                    holds.target(pctl, self.ctx, "shop", "production")
        self.assertEqual(holds.resume(pctl, self.ctx, "shop", "production"), [holds.UNREADABLE])
        self.assertFalse(path.exists())

    def test_what_it_says(self):
        def text(**kv):
            return holds.hold_text(pctl, {"ts": "2026-01-02T03:04:05Z", "to": self.B, **kv})
        self.assertEqual(text(by="dana", reason="manual"),
                         "rolled back by dana from the command line on 2026-01-02T03:04:05Z, to bbbbbbbbbbbb")
        self.assertEqual(text(by="manual", reason="manual"),
                         "rolled back from the command line on 2026-01-02T03:04:05Z, to bbbbbbbbbbbb")
        self.assertIn("cannot be read", holds.hold_text(pctl, {"by": None, "ts": None}))


@asroot.asks
class WaitsForAYes(Server):
    """What Bridge and status show of a release that waits for approval (0.26 lab: no reason was ever shown, and what a
    person had approved still asked)."""

    def setUp(self):
        super().setUp()
        pctl.reconcile(self.ctx)
        self.edir = self.ctx.env_dir("shop", "production")

    def test_the_reasons_and_the_end_of_the_question(self):
        self.assertIsNone(holds.pending(pctl, self.ctx, "shop", "production"))
        rid = "a" * 64
        pctl.write_atomic(self.edir / "pending.json", json.dumps(
            {"release": rid, "ts": pctl.iso(), "risk": {"score": 9, "level": "high", "reasons": ["a volume is removed"]}}))
        got = holds.pending(pctl, self.ctx, "shop", "production")
        self.assertEqual((got["release"], got["reasons"], got["risk"]["level"]), (rid, ["a volume is removed"], "high"))
        import console
        import envstate
        with mock.patch.object(pctl, "Ctx", lambda *a, **k: self.ctx), mock.patch.object(envstate, "absent", lambda *a, **k: []), \
                mock.patch.object(pctl, "status", lambda ctx: {"apps": [], "not_serving": []}):
            self.assertEqual(console.Api(pctl, self.ctx).app({"app": "shop", "env": "production"})["pending"]["reasons"],
                             ["a volume is removed"])
        pctl.approve(self.ctx, "shop", "production", rid)
        self.assertIsNone(holds.pending(pctl, self.ctx, "shop", "production"))

    def test_the_short_id_that_status_prints_approves_it(self):
        import cli
        rid = "ab12" * 16
        pctl.write_atomic(self.edir / "pending.json", json.dumps({"release": rid, "ts": pctl.iso(), "risk": {}}))
        events = []
        with mock.patch.multiple(cli, pctl=pctl), mock.patch.object(pctl, "Ctx", lambda *a: self.ctx), mock.patch.object(self.ctx, "event", lambda kind, **kv: events.append(kind)), \
                mock.patch.object(desired, "withdraw", lambda *a: None), mock.patch("builtins.print") as said:
            for _ in range(2):          # the second person to say yes before it is deployed read "release prefix matches 0 releases" (R14-231)
                self.assertEqual(cli.main(["approve", "shop", "production", rid[:12]]), 0)
                self.assertIn(rid, said.call_args.args[0])
        self.assertTrue((self.edir / "approvals" / rid).exists())
        self.assertEqual(events, ["deploy.approved"])

    def test_a_plan_says_that_a_release_waits_or_runs_as_a_canary(self):
        """It said "deploy" and nothing else, as of a release that nobody has seen yet."""
        self.git(NEW)
        rid = pctl.build_spec(self.ctx, "shop", "staging")["release"]
        plan = lambda: next(i for i in pctl.cmd_plan_data(self.ctx, "shop", "staging")["items"])
        self.assertNotIn("note", plan())
        import canary
        with mock.patch.object(canary, "load", lambda *a: {"release": rid}):
            self.assertEqual((plan()["action"], plan()["note"], plan()["next"]), ("deploy", "its canary is running", "pctl canary status shop"))

    def test_a_plan_names_an_app_whose_file_cannot_be_read(self):
        """It left the app out: to `pctl plan shop`, and to an agent that asks for the plan, nothing was to be done."""
        (self.ctx.repo / "apps/shop/paas.toml").write_text("name = 'shop'\nname = 'shop'\n")
        for argv in ((None, None), ("shop", None), ("shop", "staging")):
            with mock.patch.object(pctl, "log"):
                item, = pctl.cmd_plan_data(self.ctx, *argv)["items"]
            self.assertEqual((item["app"], item["env"], item["action"]), ("shop", argv[1], "error"))
            self.assertIn("not valid TOML", item["error"])

    def test_what_an_earlier_pass_decided_ends_with_a_deploy_by_hand(self):
        """`pctl status` said "not on X, which Git asks for" of an environment that had been deployed since."""
        dec = {"release": NEW, "kind": "failed", "why": "failed at canary", "next": "pctl explain", "serving": OLD}
        last = {"ts": pctl.iso(), "decisions": {"shop/staging": dec}}
        self.assertEqual(holds.shown(pctl, self.ctx, "shop", "staging", {"release": OLD}, last)["why"], "failed at canary")
        self.assertIsNone(holds.shown(pctl, self.ctx, "shop", "staging", {"release": "c" * 64}, last))
        del dec["serving"]                                                # a record of an older version
        self.assertIsNotNone(holds.shown(pctl, self.ctx, "shop", "staging", {"release": "c" * 64}, last))
        for damaged in (None, [], {}, {"decisions": []}, {"decisions": {"shop/staging": []}}):
            self.assertIsNone(holds.shown(pctl, self.ctx, "shop", "staging", {"release": OLD}, damaged))

    def test_and_with_what_else_a_person_did_since(self):
        """After `pctl resume` status still said "held" and to type `pctl resume`; while the canary that a person had started ran,
        "failed at proxy-verify: it is tried again by itself". Both until the next pass, up to a minute (R14-228)."""
        import canary
        new, old = "a" * 64, "b" * 64

        def said(kind):
            dec = {"release": new, "kind": kind, "why": f"the pass said {kind}", "next": "pctl explain shop staging", "serving": old}
            return holds.shown(pctl, self.ctx, "shop", "staging", {"release": old}, {"ts": "9", "decisions": {"shop/staging": dec}})
        holds.leave(pctl, self.ctx, "shop", "staging", new, old, "manual")
        self.assertEqual((said("held")["kind"], said("held")["next"]), ("held", "pctl resume shop staging"))
        holds.resume(pctl, self.ctx, "shop", "staging", new)
        self.assertIsNone(said("held"))
        self.assertEqual(said("failed")["why"], "the pass said failed")
        with mock.patch.object(canary, "load", lambda *a: {"release": new}):
            for kind in ("failed", "order", "canary"):
                self.assertEqual(said(kind), {"kind": "canary", "release": new, "why": "its canary is running", "next": "pctl canary status shop"})
        self.assertIsNone(said("canary"))                                 # it retreated: the next pass says what became of it

    def test_what_git_asks_for_by_now_is_said_after_a_rollback_and_not_the_release_that_was_left(self):
        """Seen after a commit had been taken back: what served was what Git asked for, and status and Bridge went on saying "not
        on X, which Git asks for: rolled back", for good. Also of a later release that failed, whose own reason nobody saw
        (R14-234)."""
        self.ctx.p["memory_budget"], clock = "4g", iter(range(10**6))
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(pctl, "iso", lambda *a: f"2026-01-01T{(n := next(clock)) // 3600:02}:{n // 60 % 60:02}:{n % 60:02}Z").start()

        def pass_() -> None:
            pctl.reconcile(self.ctx)

        def said() -> tuple | None:
            with mock.patch.object(pctl, "docker_answers", lambda *a: (False, "down")), mock.patch.object(pctl, "automation", lambda *a: {}):
                w = next(a for a in pctl.status(self.ctx)["apps"] if a["env"] == "staging")["waiting"]
            return w and (w["kind"], w["release"], w["next"])
        one = MANIFEST                                                    # without the order of a delivery
        self.git(OLD, one)
        pass_()
        old = self.ctx.active("shop", "staging")["release"]
        self.git(NEW, one)
        pass_()
        new = self.ctx.active("shop", "staging")["release"]
        self.assertNotEqual(old, new)
        pass_()

        def back() -> None:
            holds.leave(pctl, self.ctx, "shop", "staging", new, old, "manual")
            (self.ctx.env_dir("shop", "staging") / "active.json").write_text(json.dumps({"release": old, "since": pctl.iso(), "previous": new}))
        back()
        held = ("held", new, "pctl resume shop staging")
        self.assertEqual(said(), held)                                    # no pass since: the one before had said "unchanged"
        pass_()
        self.assertEqual(said(), held)
        self.git(THIRD, one)                                              # a further one, and back over both, one at a time
        pass_()
        third = self.ctx.active("shop", "staging")["release"]
        for left_, to in ((third, new), (new, old)):
            holds.leave(pctl, self.ctx, "shop", "staging", left_, to, "manual")
            (self.ctx.env_dir("shop", "staging") / "active.json").write_text(json.dumps({"release": to, "since": pctl.iso(), "previous": left_}))
        pass_()
        self.assertEqual(said(), ("held", third, "pctl resume shop staging"), "Git asks for the last one, not for the one left last")
        self.git(OLD, one)                                                # the commits are taken back
        self.assertEqual(said()[0], "held")                               # nobody has looked yet
        pass_()
        self.assertIsNone(said())
        self.git("bad", one)                                              # another release, which fails
        self.bad.add("bad")
        pass_()
        kind, release, _ = said()
        self.assertEqual((kind, release in (old, new)), ("failed", False))
        self.git(NEW, one)                                                # and the one that was left once more
        pass_()
        self.assertEqual(said(), held)
        (self.app / "paas.toml").write_text("name = 'shop'\nname = 'shop'\n")
        with mock.patch.object(pctl, "build_spec", mock.Mock(side_effect=pctl.PctlError("not valid TOML"))):
            pass_()
        self.assertEqual(said(), ("unreadable", None, "pctl validate shop"))
        self.git(NEW, one.replace("[env.staging]", "[env.other]"))        # Git asks for this environment no more
        pass_()
        self.assertIsNone(said())

    def test_a_record_that_is_no_record(self):
        for bad in ([], {"release": None}, {"release": "../../x"}, {}):
            pctl.write_atomic(self.edir / "pending.json", json.dumps(bad))
            self.assertIsNone(holds.pending(pctl, self.ctx, "shop", "production"), bad)


@asroot.asks
class Commands(Server):
    """`pctl resume`, `pctl deploy` and what `pctl status` prints."""

    def pctl(self, *argv: str) -> str:
        import io
        from contextlib import nullcontext, redirect_stdout
        out = io.StringIO()
        with mock.patch.object(pctl, "Ctx", lambda *a, **k: self.ctx), redirect_stdout(out), mock.patch.object(desired, "look", lambda *a: None), \
                mock.patch.object(pctl, "locked", lambda ctx: nullcontext()):
            self.assertEqual(pctl.main([*argv]) or 0, 0)
        return out.getvalue()

    def setUp(self):
        super().setUp()
        pctl.reconcile(self.ctx)
        self.git(NEW, MANIFEST)
        self.rid = self.build_spec(self.ctx, "shop", "production")["release"]
        holds.leave(pctl, self.ctx, "shop", "production", self.rid, self.ctx.active("shop", "production")["release"],
                    "manual")

    def test_resume(self):
        pctl.reconcile(self.ctx)
        self.assertEqual(self.serves("production"), OLD)
        self.assertIn("the next reconcile deploys what Git asks for again", self.pctl("resume", "shop", "production"))
        self.assertEqual([kv["releases"] for k, kv in self.events if k == "deploy.resumed"], [[self.rid]])
        self.assertIn("nothing was held back", self.pctl("resume", "shop", "production"))
        pctl.reconcile(self.ctx)
        self.assertEqual(self.serves("production"), NEW)

    def test_deploy_lifts_it(self):
        self.pctl("deploy", "shop", "production")
        self.assertEqual(self.serves("production"), NEW)
        self.assertEqual(holds.left(pctl, self.ctx, "shop", "production"), {})

    def test_deploy_lifts_the_hold_on_the_same_files_under_an_older_id(self):
        rel = holds.left(pctl, self.ctx, "shop", "production")
        holds._save(pctl, self.ctx, "shop", "production", {"e" * 64: rel[self.rid]})
        self.pctl("deploy", "shop", "production")
        self.assertEqual(holds.left(pctl, self.ctx, "shop", "production"), {})


if __name__ == "__main__":
    unittest.main()
