"""A deploy's images are fetched while others may have the platform's lock (pctl/fetching.py, R14-158): a registry that stalls in the
middle of a layer held up every other app, every rollback and the healing for five minutes. Real passes, real locks; `docker pull`
is a stand-in that can stall."""
import subprocess
import sys
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(ROOT / "tests" / "unit"))

import fetching  # noqa: E402
import lifecycle  # noqa: E402
import pctl  # noqa: E402
import rollout  # noqa: E402
from lifecycle import V1, V2  # noqa: E402
from test_holds import DELIVERY, MANIFEST, NEW, OLD, Server  # noqa: E402

A, B = "registry.x.test/a@sha256:" + "1" * 64, "registry.x.test/b@sha256:" + "2" * 64


def done(rc=0, out="", err=""):
    return subprocess.CompletedProcess([], rc, out, err)


class Docker:
    """What `docker image inspect` and `docker pull` answer. `held[image]`: the pull waits for it."""
    def __init__(self):
        self.here, self.held, self.bad, self.pulled = {OLD}, {}, {}, []

    def run(self, argv, check=True, timeout=None, **kw):
        if argv[:3] == ["docker", "image", "inspect"]:
            return done(0 if argv[-1] in self.here else 1)
        if argv[:2] == ["docker", "pull"]:
            self.pulled.append(argv[-1])
            if argv[-1] in self.held and not self.held[argv[-1]].wait(20):
                raise AssertionError("nobody let it go on")
            if isinstance(self.bad.get(argv[-1]), Exception):
                raise self.bad[argv[-1]]
            if argv[-1] in self.bad:
                return done(1, err=self.bad[argv[-1]])
            self.here.add(argv[-1])
            return done()
        raise AssertionError(argv)


class Passes(Server):
    """Two environments that do not wait for each other; production's image stalls."""

    def setUp(self):
        super().setUp()
        self.git(OLD, MANIFEST + DELIVERY.replace('envs = ["staging", "production"]', 'envs = ["staging"]'))
        self.docker = Docker()
        self.want = {"production": OLD, "staging": OLD}
        plain = self.build_spec

        def spec(ctx, app, env, **k):
            s = plain(ctx, app, env)
            s["compose"]["services"]["web"]["image"] = self.want[env]
            s["release"] = pctl.hashlib.sha256(f"{env}{self.want[env]}".encode()).hexdigest()
            return s

        def deploy(ctx, s, source="", ahead=None, **_):
            if ahead and ahead.wants(f"{s['app']}/{s['env']}", s):
                return fetching.FETCHING
            if ahead and (why := ahead.why([s["compose"]["services"]["web"]["image"]])):
                self.order.append(f"{s['env']} failed")
                raise pctl.DeployFailed(f"{s['env']}: {why}")
            return self.deploy(ctx, s, source)
        for name, new in {"run": self.docker.run, "build_spec": spec, "deploy": deploy}.items():
            p = mock.patch.object(pctl, name, new)
            p.start()
            self.addCleanup(p.stop)
        pctl.reconcile(self.ctx)
        self.order.clear()

    def reconcile(self, **k):
        with pctl.locked(self.ctx) as turn:
            return pctl.reconcile(self.ctx, turn=turn, **k)

    def test_the_others_go_on_while_an_image_stalls(self):
        """Measured: pushed at 15:33:35, live at 15:38:02, because another app's registry had stalled; the watchdog waited too."""
        self.docker.held[A] = threading.Event()
        self.want["production"] = A
        seen = []

        def person():
            end = time.monotonic() + 15
            while not self.docker.pulled and time.monotonic() < end:
                time.sleep(0.005)
            with pctl.locked(self.ctx):                     # a rollback, the watchdog: the lock is free while it stalls
                seen.append("had the lock")
            self.want["staging"] = NEW                      # and what is pushed meanwhile is deployed
            while self.serves("staging") != NEW and time.monotonic() < end:
                time.sleep(0.005)
            seen.append(self.serves("staging"))
            seen.append(self.serves("production"))
            self.docker.held[A].set()
        t = threading.Thread(target=person)
        t.start()
        self.addCleanup(t.join)
        self.docker.here.add(NEW)
        with mock.patch.object(fetching, "EVERY", 0.02):
            s = self.reconcile()
        t.join()
        self.assertEqual(seen, ["had the lock", NEW, OLD])
        self.assertEqual((self.serves("production"), self.docker.pulled), (A, [A]))      # asked for once
        self.assertEqual(sorted(s["deployed"]), ["shop/production", "shop/staging"])
        self.assertEqual((s["waiting"], s["failed"]), ([], []))

    def test_what_did_not_come_is_a_failed_deploy_and_told_once(self):
        self.want["production"] = A
        self.docker.bad[A] = "Error response from daemon: manifest unknown"
        with mock.patch.object(fetching, "EVERY", 0.02):
            s = self.reconcile()
        self.assertEqual(self.docker.pulled, [A])
        self.assertEqual(s["failed"], [f"shop/production: production: {A}: Error response from daemon: manifest unknown"])
        self.assertEqual((s["standing"], [x for x in self.order if "failed" in x]), ([], ["production failed"]))
        with mock.patch.object(fetching, "EVERY", 0.02):
            s = self.reconcile()
        self.assertEqual((s["failed"], len(s["standing"])), ([], 1))                  # the next run has said nothing new

    def test_a_failure_before_the_wait_still_fails_the_job(self):
        self.want.update(production=A, staging=B)
        self.docker.held[A], self.docker.bad[B] = threading.Event(), "denied"
        threading.Timer(0.3, self.docker.held[A].set).start()
        with mock.patch.object(fetching, "EVERY", 0.02):
            s = self.reconcile()
        self.assertEqual(len(s["failed"]), 1)
        self.assertIn("denied", s["failed"][0])
        self.assertEqual((s["standing"], self.serves("production")), ([], A))

    def test_what_failed_is_asked_for_again_once_by_a_person(self):
        """--retry-failed is for each release once: not again in every pass that waits for the image of another."""
        asked = []
        import holds
        real = holds.decision
        self.want["production"] = A
        self.docker.held[A] = threading.Event()
        threading.Timer(0.3, self.docker.held[A].set).start()

        def decision(p, ctx, app, env, spec, retry_failed=False):
            asked.append((env, retry_failed))
            return real(p, ctx, app, env, spec, retry_failed=retry_failed)
        with mock.patch.object(fetching, "EVERY", 0.02), mock.patch.object(holds, "decision", decision):
            self.reconcile(retry_failed=True)
        self.assertEqual(asked[:2], [(e, True) for e, _ in asked[:2]])
        self.assertEqual({e: {r for x, r in asked[2:] if x == e} for e in ("staging", "production")}, {"staging": {False}, "production": {True}})


class Ahead(unittest.TestCase):
    def setUp(self):
        self.docker = Docker()
        self.p = mock.Mock(run=self.docker.run, redact=lambda s: s)
        self.given = []
        outer = self

        class Turn:
            @staticmethod
            def aside():
                class With:
                    def __enter__(self):
                        outer.given.append("free")

                    def __exit__(self, *a):
                        outer.given.append("held")
                return With()
        self.turn = Turn()

    def spec(self, *images):
        return {"compose": {"services": {f"s{n}": {"image": i} for n, i in enumerate(images)}}}

    def test_nothing_is_missing(self):
        a = fetching.Ahead(self.p, self.turn)
        self.assertFalse(a.wants("shop/production", self.spec(OLD, OLD)))
        self.assertEqual((a.keys, a.awaited, self.docker.pulled), (set(), set(), []))

    def test_rehearsals_run_one_after_the_other_beside_the_images(self):
        a, running, most, gate = fetching.Ahead(self.p, self.turn), [], [], threading.Event()

        def work(n):
            def go():
                running.append(n)
                most.append(len(running))
                gate.wait(5)
                running.remove(n)
            return go
        self.docker.held[A] = threading.Event()
        self.assertTrue(a.wants("shop/production", self.spec(A)))
        self.assertTrue(a.rehearses("shop/staging", "one", work("one")))
        self.assertTrue(a.rehearses("shop/production", "two", work("two")))
        self.assertTrue(a.rehearses("shop/staging", "one", work("again")))                # it is on its way
        self.assertEqual(a.awaited, {"shop/production", "shop/staging"})
        gate.set()
        while not (a.said["one"] and a.said["two"]):
            a.wait(0.05)
        self.docker.held[A].set()
        self.assertEqual((set(most), a.said["one"]), ({1}, fetching.HERE))
        self.assertFalse(a.rehearses("shop/staging", "one", work("again")))               # once for each pair of releases, whatever became of it

    def test_asked_from_the_beginning_until_they_are_here(self):
        asked = []

        def ask(ahead):
            asked.append(set(self.docker.here))
            return fetching.FETCHING if ahead.wants("shop/production", self.spec(A, B)) else "deployed"
        self.assertEqual(fetching.deployed(self.p, self.turn, ask), "deployed")
        self.assertEqual(sorted(self.docker.pulled), [A, B])
        self.assertEqual(asked[-1], {OLD, A, B})
        self.assertEqual(self.given, ["free", "held"] * (len(asked) - 1))

    def test_what_never_comes_is_named(self):
        for bad, said in ((subprocess.TimeoutExpired("docker", 900), "it did not arrive within 15 minutes"), ("denied", "denied"), (OSError(12, "no memory"), "no memory")):
            self.docker.bad[A] = bad
            with self.subTest(said):
                a = fetching.Ahead(self.p, self.turn)
                self.assertTrue(a.wants("shop/production", self.spec(A)))
                a.wait(10)
                self.assertFalse(a.wants("shop/production", self.spec(A)))          # not a second time
                self.assertIn(said, a.why([OLD, A]))
                self.assertIsNone(a.why([OLD]))

    def test_one_that_came_and_is_gone_again_is_no_failure(self):
        a = fetching.Ahead(self.p, self.turn)
        a.wants("shop/production", self.spec(A))
        a.wait(10)
        self.docker.here.discard(A)
        self.assertFalse(a.wants("shop/production", self.spec(A)))
        self.assertIsNone(a.why([A]))                                                 # the deploy itself fetches it

    def test_a_run_that_is_old_begins_no_other(self):
        """The unit has a time of its own: an image asked for in its last minutes would be cut off with it."""
        a = fetching.Ahead(self.p, self.turn, begin=-1)
        self.assertTrue(a.wants("shop/production", self.spec(A)))                      # it waits for the next run
        self.assertEqual((a.awaited, self.docker.pulled), (set(), []))

    def test_the_first_of_two_goes_on_at_once(self):
        self.docker.held[A] = threading.Event()
        self.addCleanup(self.docker.held[A].set)
        a = fetching.Ahead(self.p, self.turn)
        for key, image in (("shop/production", A), ("shop/staging", B)):
            a.wants(key, self.spec(image))
        while B not in self.docker.here or not a.said[B]:                              # it came before anybody waited
            time.sleep(0.005)
        t = time.monotonic()
        a.wait(30)
        self.assertLess(time.monotonic() - t, 10)
        self.assertFalse(a.wants("shop/staging", self.spec(B)))

    def test_a_wait_ends_with_its_time(self):
        self.docker.held[A] = threading.Event()
        self.addCleanup(self.docker.held[A].set)
        a = fetching.Ahead(self.p, self.turn)
        a.wants("shop/production", self.spec(A))
        t = time.monotonic()
        a.wait(0.05)
        self.assertLess(time.monotonic() - t, 5)
        self.assertTrue(a.wants("shop/production", self.spec(A)))                      # still on its way, and asked for once
        self.assertEqual(self.docker.pulled, [A])
        self.assertEqual(self.given, ["free", "held"])


class HereOrNot(unittest.TestCase):
    def setUp(self):
        self.docker = Docker()
        self.p = types.SimpleNamespace(run=self.docker.run, redact=pctl.redact)

    def test_the_registry_is_asked_only_for_what_is_not_here(self):
        """`docker pull` asks it always: no database could be made while Docker Hub did not answer, though its image was on the server."""
        self.docker.bad[OLD] = "lookup registry-1.docker.io: no such host"
        fetching.need(self.p, OLD)
        self.assertEqual(self.docker.pulled, [])
        fetching.need(self.p, A)
        self.assertEqual((self.docker.pulled, A in self.docker.here), ([A], True))

    def test_what_a_start_lacked_is_brought_and_only_then_it_is_tried_again(self):
        spec = {"compose": {"services": {"web": {"image": OLD}, "job": {"image": A}, "worker": {"image": B}, "more": {"image": A}}}}
        self.docker.bad[B] = "Error response from daemon: denied"
        self.assertFalse(fetching.brought(self.p, spec), "one of two came")
        self.assertEqual(self.docker.pulled, [A, B])
        del self.docker.bad[B]
        self.assertTrue(fetching.brought(self.p, spec))
        self.assertEqual(self.docker.pulled, [A, B, B])
        self.assertFalse(fetching.brought(self.p, spec), "nothing was missing: the start failed for another reason")

    def test_a_registry_that_never_answers_is_not_asked_for_the_next_app(self):
        silent, spec = set(), {"compose": {"services": {"web": {"image": A}}}}
        self.docker.bad[A] = subprocess.TimeoutExpired("docker pull", 300)
        self.assertEqual([fetching.brought(self.p, spec, silent) for _ in range(2)], [False, False])
        self.assertEqual((self.docker.pulled, silent), ([A], {"registry.x.test"}))


class Asked(unittest.TestCase):
    """The deploy's own part (rollout.py)."""
    def rollout(self, ahead, violations=(), pending=None, approve=False):
        p = mock.Mock(read_json=lambda f, d: pending)
        f = mock.MagicMock()
        f.__truediv__.return_value = mock.Mock(exists=lambda: pending is not None, __truediv__=None)
        ctx = mock.Mock(env_dir=lambda a, e: f)
        spec = {"app": "shop", "env": "production", "release": "r1", "project": "x", "violations": list(violations),
                "compose": {"services": {"web": {"image": A}}}}
        r = rollout.Rollout(p, ctx, spec, "git", approve, "deploy", ahead)
        r.approved = lambda: approve
        return r

    def test_which_releases_fetch(self):
        ahead = mock.Mock(wants=lambda key, spec: key == "shop/production")
        self.assertTrue(self.rollout(ahead).fetched_first())
        self.assertFalse(self.rollout(None).fetched_first())                            # a rollback: its images are here
        self.assertFalse(self.rollout(ahead, violations=["registry not allowed"]).fetched_first())
        self.assertFalse(self.rollout(ahead, pending={"release": "r1"}).fetched_first())      # every minute, for days
        self.assertTrue(self.rollout(ahead, pending={"release": "r1"}, approve=True).fetched_first())
        self.assertTrue(self.rollout(ahead, pending={"release": "r0"}).fetched_first())


class WholeDeploy(lifecycle.Sim):
    """The real deploy, its files and its records."""
    def setUp(self):
        super().setUp()
        self.deploy(V1)
        self.image = self.spec_of(V2)["compose"]["services"]["web"]["image"]
        self.on("image", "inspect", self.image)                         # it is not here
        self.forget()

    def test_it_begins_when_its_images_are_known(self):
        ahead = mock.Mock(wants=lambda key, spec: True)
        self.assertEqual(self.deploy(V2, ahead=ahead), fetching.FETCHING)
        self.assertEqual((self.active(), self.events), (V1, []))
        self.assertFalse((self.edir / "journal.json").exists())
        self.assertFalse([c for c in self.commands if "pull" in c or "up" in c])

    def test_one_that_did_not_come_is_not_asked_for_with_the_lock_in_hand(self):
        ahead = mock.Mock(wants=lambda key, spec: False, why=lambda images: f"{images[0]}: it did not arrive within 15 minutes")
        with self.assertRaisesRegex(self.pctl.DeployFailed, "at pull .will retry.: .*it did not arrive within 15 minutes"):
            self.deploy(V2, ahead=ahead)
        self.assertFalse([c for c in self.commands if "pull" in c])
        self.assertEqual(self.active(), V1)
        self.assertTrue((self.edir / "retry.json").exists())             # and it is tried again later, not at once


if __name__ == "__main__":
    unittest.main()
