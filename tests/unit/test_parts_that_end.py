"""An app with a part that does one thing and ends, as a `migrate` beside the web (composefile.once; R14-255). Another part waits for its end:
`depends_on` with `condition: service_completed_successfully`. Every container was started again when it ended, so that part never had ended,
the web never started, and the deploy failed after wait_timeout with nothing that said why."""
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import composefile  # noqa: E402
import composeimport  # noqa: E402
import diagnose  # noqa: E402
import intel  # noqa: E402
import lifecycle  # noqa: E402
import manifest  # noqa: E402
import pctl  # noqa: E402
import releasespec  # noqa: E402
import restarts  # noqa: E402
from test_composeimport import Ctx, compose_cli, direct  # noqa: E402

DONE, UP = "service_completed_successfully", "service_healthy"
IMAGE = "registry.x.test/shop@sha256:" + "a" * 64
V1, V2 = lifecycle.V1, lifecycle.V2


def waits(**on) -> dict:
    return {"image": IMAGE, "depends_on": {n: {"condition": c, "required": True} for n, c in on.items()}}


class WhichOnes(unittest.TestCase):
    def test_the_one_whose_end_is_waited_for(self):
        one = {"image": IMAGE}
        for services, want in (({"web": one}, set()), ({"web": waits(db=UP), "db": one}, set()), ({"web": waits(prepare=DONE), "prepare": one}, {"prepare"}),
                               ({"web": waits(seed=DONE, db=UP), "seed": waits(schema=DONE, db=UP), "schema": one, "db": one}, {"seed", "schema"}),
                               ({"web": waits(gone=DONE)}, set()), ({"web": {**one, "depends_on": ["prepare"]}, "prepare": one}, set())):
            self.assertEqual(composefile.once({"services": services}), want, services)
        self.assertEqual((composefile.once({}), composefile.once({"services": None})), (set(), set()))

    def test_it_is_not_counted_among_what_goes_on(self):
        """The watchdog, the doctor and the memory that is set aside go by this number."""
        compose = {"services": {"web": waits(prepare=DONE), "prepare": {"image": IMAGE}, "worker": {"image": IMAGE}}}
        for copies, want in ((1, 2), (3, 4)):
            envc = {"replicas": copies, "memory": "100m"}
            self.assertEqual(manifest.expected_containers(pctl, {"compose": compose, "env_config": envc}), want)
            self.assertEqual(manifest.services_memory(pctl, compose, envc), want * 100 * 1024 ** 2)

    def test_the_one_that_answers_the_visitors_cannot_be_one(self):
        paas = {"name": "shop", "route_service": "web", "port": 8080, "health_path": "/"}
        ctx = mock.Mock(policy={"allowed_registries": ["registry.x.test/"], "max_memory": "1g", "max_cpus": 2, "app_ports": [], "require_healthcheck": False},
                        p={"domain": "x.test", "allowed_public_ports": []})
        web = {**waits(), "user": "10001"}
        for services, want in (({"web": web, "after": {**waits(web=DONE), "user": "10001"}}, True), ({"web": {**web, **waits(after=DONE)}, "after": web}, False)):
            got = manifest.check_policy(pctl, ctx, "shop", paas, {**pctl.ENV_DEFAULTS, "secrets_for": []}, {"services": services})
            self.assertEqual(any("waits for the end of 'web'" in x and "does not end" in x for x in got), want, got)


class ItRuns(lifecycle.Sim):
    """Through the real deploy, watchdog and restart, with the real second file for Compose (releasespec.render_override)."""

    def setUp(self):
        super().setUp()
        self.w.ends = {"prepare": 0}
        self.pctl.render_override = lambda ctx, spec: releasespec.render_override(
            self.pctl, ctx, {**spec, "env_config": {"cpus": 0.5, "pids": 64, "read_only": True, "secrets_for": [], **spec["env_config"]}})

    def with_one(self, rid: str, **env_config) -> dict:
        s = self.release(rid, **env_config)
        s["compose"]["services"] = {"web": waits(prepare=DONE), "prepare": {"image": IMAGE}}
        return s

    def there(self) -> list[str]:
        return sorted("-".join(c["Name"].rsplit("-", 2)[1:]) + (" runs" if c["State"]["Running"] else f" ended {c['State']['ExitCode']}")
                      for c in self.w.containers.values())

    def lose(self, part: str) -> None:
        self.w.containers = {k: c for k, c in self.w.containers.items() if f"-{part}-" not in c["Name"]}

    def test_the_web_starts_when_it_has_ended(self):
        self.with_one(V1)
        self.assertEqual(self.deploy(V1), "deployed")
        self.assertEqual((self.there(), self.w.ran, self.w.served()[0]), (["prepare-1 ended 0", "web-1 runs"], ["prepare"], 200))
        self.assertEqual(self.watch(3), [], "it is not missed")
        said = self.w.told(f"shop-production-{V1[:12]}")
        self.assertEqual([(n, s["restart"], s["labels"].get("paas.once")) for n, s in sorted(said.items())], [("prepare", "no", "true"), ("web", "unless-stopped", None)])

    def test_one_that_was_lost_or_removed(self):
        self.with_one(V1)
        self.deploy(V1)
        self.lose("prepare")                                     # `docker container prune`
        self.assertEqual((self.watch(2), self.there()), ([], ["web-1 runs"]))
        self.lose("web")
        self.assertIn("revived 1 missing container(s)", " ".join(self.watch()))
        self.assertEqual((self.there(), self.w.ran), (["prepare-1 ended 0", "web-1 runs"], ["prepare"] * 2), "it runs again before the web does")

    def test_the_next_release_and_one_whose_part_fails(self):
        self.with_one(V1)
        self.deploy(V1)
        self.with_one(V2)
        self.deploy(V2)
        self.assertEqual((self.there(), self.w.served()[1]), (["prepare-1 ended 0", "web-1 runs"], V2), "nothing of the one before is left")
        self.w.ends = {"prepare": 1}
        self.with_one(lifecycle.V3)
        with self.assertRaises(self.pctl.PctlError):
            self.deploy(lifecycle.V3)
        self.assertEqual((self.there(), self.w.served()[1]), (["prepare-1 ended 0", "web-1 runs"], V2))

    def test_started_again_copy_by_copy(self):
        """Compose waits for one that is named by itself until it runs, and one that ends never does: it is left to what each copy waits for."""
        self.with_one(V1, replicas=2, wait_timeout=30)
        self.deploy(V1)
        self.commands.clear()
        restarts.restart(self.pctl, self.ctx, "shop", "production", by="test")
        ups = [c[c.index("up"):] for c in self.commands if "compose" in c and "up" in c]
        self.assertEqual([[x for x in u if x in ("prepare", "web", "--no-deps", "--force-recreate")] for u in ups], [[], []])
        self.assertEqual(self.there(), ["prepare-1 ended 0", "web-3 runs", "web-4 runs"])


class WhatIsSaid(unittest.TestCase):
    def test_one_that_failed_and_one_that_took_too_long(self):
        not_met = 'Container shop-web-1 not started: condition "service_completed_successfully" of service "prepare" not met \n'
        for error, logs, want in ((not_met + 'service "prepare" didn\'t complete successfully: exit 1', "prepare-1 | prepared", "part_failed"),
                                  (not_met + "timeout waiting for dependencies", "prepare-1 | still at it", "part_slow"),
                                  (not_met + 'service "prepare" didn\'t complete successfully: exit 1',        # its own words say more
                                   'prepare-1 | connection to server at "db" (10.0.0.2), port 5432 failed: Connection refused', "dependency")):
            got = diagnose.of_record({"result": "failed", "release": V1, "stage": "health", "error": error, "logs": logs}, "shop", "production", 8080)
            self.assertEqual(got["class"], want, got)
        self.assertIn("wait_timeout", diagnose.classify_failure(not_met + "timeout waiting for dependencies", "shop", "production")["actions"][0])

    def test_one_whose_end_nobody_waits_for(self):
        """It is started again for ever, and that was called crashes."""
        def of(**c) -> list[tuple]:
            app = {"app": "shop", "env": "production", "containers": [{"name": "shop-mc-1", "restarts": 8, **c}]}
            return [(f["severity"], f["title"].partition("shop/production")[2]) for f in intel._edge_and_apps({"proxy": True, "apps": [app]})]
        self.assertEqual(of(state="restarting", exit=0), [("high", ": a part of it ends by itself, and is started again each time")])
        self.assertEqual(of(state="restarting", exit=1), [("high", " container not running"), ("medium", " restarted 8 times")])
        self.assertEqual(of(state="restarting", exit=0, restarts=1), [("high", " container not running")])


class Imported(unittest.TestCase):
    TEXT = """
services:
  web:
    image: ghcr.io/acme/shop:1
    ports: ["8080:8080"]
    depends_on:
      db-setup: {condition: service_completed_successfully}
  db-setup:
    image: ghcr.io/acme/shop:1
    command: ["migrate"]
    restart: on-failure
  mc:
    image: ghcr.io/acme/mc:1
    restart: "no"
"""

    @unittest.skipUnless(compose_cli(), "needs the Compose CLI")
    def test_the_review_says_which_part_ends(self):
        with mock.patch.object(pctl, "sandboxed", lambda cmd, src, extra_env=None, text=None: direct(cmd, src, extra_env, text)):
            data, vars_ = composeimport.parse(pctl, self.TEXT)
            pl = composeimport.plan(pctl, Ctx(), data, vars_, {"name": "shop"})
        said = {f["service"]: (f["level"], f["text"]) for f in pl["findings"] if " end" in f["text"]}
        self.assertEqual({k: v[0] for k, v in said.items()}, {None: "info", "mc": "warn"}, pl["findings"])
        self.assertTrue(said[None][1].startswith("dbsetup does one thing and ends"), said[None][1])
        self.assertIn("runs at every start", said[None][1])
        self.assertIn("mc: { condition: service_completed_successfully }", said["mc"][1])
        self.assertEqual([s["service"] for s in pl["services"] if s.get("once")], ["dbsetup"])
        self.assertEqual(composefile.once({"services": json.loads(json.dumps(data["services"]))}), {"db-setup"})


if __name__ == "__main__":
    unittest.main()
