"""One account of an environment for status, explain and the doctor (pctl/envstate.py): an environment whose first deploy
failed is there (OPX-5), a failure ends when it no longer stands between Git and the server (OPX-8), and the log of a release
that is gone can still be read."""
import contextlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(ROOT / "tests" / "unit"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import asroot  # noqa: E402

import cmd_apps  # noqa: E402
import diagnose  # noqa: E402
import envstate  # noqa: E402
import logfollow  # noqa: E402
import fetching  # noqa: E402
from lifecycle import APP, ENV, V1, V2, V3, Sim  # noqa: E402

KEY = f"{APP}/{ENV}"
SAID = "web-1  | FATAL: the setting PAYMENT_KEY is missing"


class State(Sim):
    def setUp(self):
        super().setUp()
        self.pctl.automation = lambda ctx: {}
        self.on("logs", code=0, out=SAID)

    def status(self) -> dict:
        return self.pctl.status(self.ctx)

    def explain(self) -> dict:
        return self.pctl.explain(self.ctx, APP, ENV)

    def test_a_first_deploy_that_fails(self):
        self.w.quality[V1] = "unhealthy"
        self.reconcile(V1)
        st = self.status()
        self.assertEqual(st["apps"], [])
        only = st["not_serving"][0]
        self.assertEqual((only["app"], only["env"], only["state"], only["serving"], only["wants"]), (APP, ENV, "retrying", None, V1))
        self.assertIn("nothing serves", only["said"])
        self.assertIn("the setting PAYMENT_KEY is missing", only["said"])
        e = self.explain()
        self.assertIn("nothing serves", e["message"])
        self.assertEqual(e["failure"]["own"], "FATAL: the setting PAYMENT_KEY is missing")
        text = cmd_apps._human("explain", e)
        self.assertIn("app said: FATAL: the setting PAYMENT_KEY is missing", text)
        found = json.dumps(self.found())
        self.assertIn("its first deploy failed", found)
        self.assertIn("never live", found)
        self.assertNotIn("keeps serving", found)
        self.w.quality[V1] = "good"
        self.reconcile(retry_failed=True)
        self.assertEqual(self.status()["not_serving"], [])
        self.assertIsNone(self.explain()["failure"])

    def test_bridge_shows_it_beside_the_apps_and_on_its_own_page(self):
        import console
        self.w.quality[V1] = "unhealthy"
        self.reconcile(V1)
        api = console.Api(self.pctl, None)
        api.ctx = lambda: self.ctx
        for name, value in (("capacity", {}), ("doctor_findings", []), ("cached", {}), ("all_active", [])):
            self.addCleanup(setattr, self.pctl, name, getattr(self.pctl, name))
            setattr(self.pctl, name, lambda *a, _v=value, **k: _v)
        row = api.overview({})["not_serving"][0]
        self.assertEqual((row["app"], row["env"], row["state"]), (APP, ENV, "retrying"))
        self.assertIn("the setting PAYMENT_KEY is missing", row["said"])
        self.assertIn("PAYMENT_KEY", row["failed"])
        page = api.app({"app": APP, "env": ENV})
        self.assertIsNone(page["active"])
        self.assertEqual(page["absent"]["failure"]["own"], "FATAL: the setting PAYMENT_KEY is missing")

    def found(self) -> list[dict]:
        """The doctor's findings about deploys, with every answer it needs from outside replaced."""
        nothing = {n: mock.Mock(return_value={}) for n in ("capacity", "audit_cached", "backup_status", "gitops_status")}
        with mock.patch.multiple(self.pctl, **nothing), mock.patch.object(self.pctl, "cached", lambda c, k, t, fn: fn()), \
                mock.patch.object(self.pctl, "drift_cached", lambda c, t: self.pctl.drift(c)):
            return self.pctl.doctor_findings(self.ctx)

    def test_a_first_deploy_by_hand_that_failed_is_there_too(self):
        self.reconcile(V1)                                         # makes the app's files in Git
        self.pctl.destroy(self.ctx, APP, ENV)
        (self.ctx.state / "last_reconcile.json").unlink()
        self.w.quality[V2] = "unhealthy"
        with self.assertRaises(self.pctl.PctlError):
            self.deploy(V2)
        self.assertEqual([(x["app"], x["env"]) for x in self.status()["not_serving"]], [(APP, ENV)])

    def test_only_an_app_that_served_is_told_to_go_back(self):
        """The advice for an image that never came ends with a rollback: there is nothing to roll back to before the first."""
        slow = {"class": "registry_stalled", "title": "t", "own": "", "actions": ["pctl deploy a b", "Rollback works offline: pctl rollback a b"]}
        self.w.quality[V1] = "unhealthy"
        self.reconcile(V1)
        with mock.patch.object(diagnose, "of_record", return_value=dict(slow)):
            self.assertEqual(self.explain()["failure"]["actions"], ["pctl deploy a b"])
        self.w.quality[V1] = "good"
        self.reconcile(retry_failed=True)
        self.w.quality[V2] = "unhealthy"
        self.reconcile(V2)
        with mock.patch.object(diagnose, "of_record", return_value=dict(slow)):
            self.assertEqual(len(self.explain()["failure"]["actions"]), 2)

    def test_what_goes_on_before_a_deploy_is_said(self):
        """`pctl explain` said "the next reconcile deploys what Git asks for" while the rehearsal ran (0.27 lab)."""
        self.reconcile(V1)
        f = self.ctx.state / "last_reconcile.json"
        self.git[(APP, ENV)] = V2
        rec = json.loads(f.read_text())
        for kind, why in fetching.WAITS.items():
            f.write_text(json.dumps({**rec, "decisions": {f"{APP}/{ENV}": {"kind": kind, "why": why, "action": "wait", "release": V2, "serving": V1}}}))
            with self.subTest(kind):
                self.assertEqual((self.explain()["message"], kind in envstate.STATES), (f"{APP}/{ENV}: {why}", True))

    def test_one_that_waits_for_a_person_says_what_for(self):
        """`pctl import` and `pctl explain` said "waits for approval" and not why (R14-282)."""
        self.reconcile(V1)
        edir = self.ctx.env_dir(APP, ENV)
        dec = {"release": V2, "action": "deploy", "kind": "approval", "why": "waits for approval", "next": f"pctl approve {APP} {ENV} {V2}"}
        of = lambda act: envstate.of(self.pctl, self.ctx, APP, ENV, dec, act=act)  # noqa: E731
        serving = self.ctx.active(APP, ENV)
        for risk, said in (({"reasons": ["a volume is removed", "low memory headroom after deploy (3%)"]}, "waits for approval: a volume is removed; low memory headroom after deploy (3%)"),
                           ({"reasons": []}, "waits for approval"), ({}, "waits for approval")):
            self.pctl.write_atomic(edir / "pending.json", json.dumps({"release": V2, "ts": self.pctl.iso(), "risk": risk}))
            with self.subTest(risk):
                self.assertEqual((of(serving)["said"], of(serving)["state"]), (said, "approval"))
                self.assertEqual(of({})["said"], said)
        self.pctl.write_atomic(edir / "history.jsonl", json.dumps({"release": V2, "ts": self.pctl.iso(), "result": "failed", "stage": "health", "error": "x is unhealthy"}) + "\n")
        self.pctl.write_atomic(edir / "pending.json", json.dumps({"release": V2, "ts": self.pctl.iso(), "risk": {"reasons": ["secrets changed"]}}))
        self.assertTrue(of({})["said"].endswith("; waits for approval: secrets changed"), of({})["said"])

    def test_a_failure_that_is_over_is_not_explained_for_ever(self):
        self.reconcile(V1)
        self.w.quality[V2] = "unhealthy"
        self.reconcile(V2)
        self.assertEqual(self.explain()["failure"]["release"], V2)
        self.reconcile(V1)                                         # Git went back: the server runs what it asks for
        e = self.explain()
        self.assertEqual((e["state"], e["failure"], e["serving"]), ("serving", None, V1))
        self.reconcile(V3)
        e = self.explain()
        self.assertEqual((e["state"], e["failure"], e["serving"]), ("serving", None, V3))
        self.assertIn("what Git asks for", e["message"])

    def test_a_persons_rollback_is_explained_as_one(self):
        self.reconcile(V1)
        self.reconcile(V2)
        self.rollback()
        e = self.explain()
        self.assertEqual((e["state"], e["failure"], e["next"]), ("held", None, f"pctl resume {APP} {ENV}"))

    def test_an_unreadable_manifest(self):
        self.reconcile(V1)
        with mock.patch.object(self.pctl, "build_spec", side_effect=self.pctl.PctlError("compose.yaml: line 3: bad")):
            e = self.explain()
        self.assertEqual((e["state"], e["serving"]), ("unreadable", V1))
        self.assertIn("line 3: bad", e["message"])

    def test_an_app_nobody_knows_is_an_error(self):
        with mock.patch.object(self.pctl, "build_spec", side_effect=self.pctl.PctlError("no app 'nope'")), \
                self.assertRaisesRegex(self.pctl.PctlError, "no app"):
            self.pctl.explain(self.ctx, "nope", ENV)

    def test_every_way_a_deploy_stops_has_a_state(self):
        """decide's own kinds: test_decide. These come from an app's files, and from what deploy() raises."""
        def below(c):
            return [c, *(x for s in c.__subclasses__() for x in below(s))]
        kinds = {"unreadable", "error"} | {getattr(c, "kind", "error") for c in below(self.pctl.PctlError)}
        self.assertLessEqual({"blocked", "fenced"}, kinds)
        for k in kinds:
            self.assertIn(envstate._OF.get(k, k), envstate.STATES, k)

    def test_a_decision_is_over_once_its_release_serves(self):
        self.reconcile(V1)
        got = envstate.of(self.pctl, self.ctx, APP, ENV, {"release": V1, "kind": "failed", "action": "skip", "why": "x"})
        self.assertEqual((got["state"], got["failure"]), ("serving", None))


@asroot.asks
class Logs(State):
    def logs(self, *a) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.object(self.pctl, "Ctx", lambda *x, **k: self.ctx):
            rc = self.pctl.main(["logs", APP, ENV, *a])
        return rc, out.getvalue(), err.getvalue()

    def test_the_log_of_a_release_that_failed(self):
        self.reconcile(V1)
        self.w.quality[V2] = "unhealthy"
        self.reconcile(V2)
        rc, out, err = self.logs("--release", V2[:12])
        self.assertEqual(rc, 0)
        self.assertIn("PAYMENT_KEY", out)
        self.assertIn("failed at health", err)
        rc, out, err = self.logs("--release", V1[:12])
        self.assertEqual((rc, out), (1, ""))
        self.assertIn("no log of", err)

    def test_the_log_is_of_the_service_visitors_reach(self):
        """Not every app calls it "web": up to 0.25 `pctl logs`, Bridge's Logs and the AI tools showed nothing for the others."""
        import console
        import mcptools
        self.reconcile(V1)
        asked, whole = [], self.pctl.stored_spec

        def spec(*a, **k):
            s = whole(*a, **k)
            return {**s, "meta": {**s["meta"], "route_service": "shopfront"}}

        def read(argv, *a, **k):
            asked.append(argv[-1])
            return [(["a line"], "s=1")]
        with mock.patch.multiple(self.pctl, stored_spec=spec, load_redactions=mock.Mock()), mock.patch.object(logfollow, "_read", read):
            api = console.Api(self.pctl, None)
            api.ctx = lambda: self.ctx
            for lines in (self.logs()[1].splitlines(), api.logs({"app": APP, "env": ENV})["lines"],
                          mcptools.tools(self.pctl, self.ctx, "read")["app_logs"][2]({"app": APP, "env": ENV})["lines"]):
                self.assertEqual(lines, ["a line"])
            self.logs("--service", "worker")
            self.assertEqual(asked, [f"CONTAINER_TAG=paas/{APP}/{ENV}/shopfront"] * 3 + [f"CONTAINER_TAG=paas/{APP}/{ENV}/worker"])
        with mock.patch.object(self.ctx, "active", return_value=None):          # nothing serves: only what a failed release left
            self.assertEqual(envstate.front(self.pctl, self.ctx, APP, ENV), "web")


if __name__ == "__main__":
    unittest.main()
