"""`pctl service update` (pctl/svcupdate.py): a data service gets the fixes of its engine's minor releases (DR-20).

Up to 0.25 a service ran the image it was created with for ever, and nothing said so. Docker and the engines are stand-ins
here; poc/day2-guest.py updates a real PostgreSQL and a real Valkey."""
import unittest
from unittest import mock

import test_service_restore as R
from test_service_restore import done, pctl, services

import attention  # noqa: E402
import svcupdate  # noqa: E402

OLD = "docker.io/library/postgres:17-alpine@sha256:" + "0" * 64
NEW = services.CATALOG["postgres"]["image"]
VERSION = services.CATALOG["postgres"]["version"]


class Base(R.Base):
    def setUp(self):
        super().setUp()
        self.service("main", "postgres", image=OLD, version="17.10", major=17, last_backup={"ts": "2026-12-21T03:15:00Z", "ok": True})
        self.did, self.runs, self.bad, self.says, self.dbs, self.here = [], OLD, {}, None, ["shop"], {OLD}
        self.proof = {"ok": True, "backup": "2026-12-22T03:00:00Z", "proved": ["restored", "bytes"], "checks": []}
        for name, new in (("backup", self.backup), ("drill", self.drill), ("start", self.start), ("drill_room", lambda *a: None),
                          ("databases_of", lambda p, svc: (self.dbs, [])),
                          ("_exec", lambda p, svc, sql, **k: self.says or services.load(self.ctx, "main")["version"])):
            m = mock.patch.object(services, name, new)
            m.start()
            self.addCleanup(m.stop)

    def run_(self, cmd, **kw):
        if cmd[:4] == ["docker", "inspect", "-f", "{{.Config.Image}}"]:
            return done(self.runs)
        if cmd[:3] == ["docker", "image", "inspect"]:
            return done(rc=0 if cmd[3] in self.here else 1)
        if cmd[:2] in (["docker", "pull"], ["docker", "stop"], ["docker", "rm"]):
            self.did.append(cmd[1] if cmd[1] != "pull" else f"pull {cmd[-1][-4:]}")
        return super().run_(cmd, **kw)

    def backup(self, p, ctx, name):
        self.did.append("backup")
        svc = services.load(ctx, name)
        svc["last_backup"] = {"ts": "2026-12-22T03:00:00Z", "ok": True}
        services.save(pctl, ctx, svc)

    def drill(self, p, ctx, name, who="cli", image=None):
        self.did.append(f"drill {image[-4:]}")
        self.assertEqual(services.load(ctx, name)["image"], OLD, "the record says what runs until it runs")
        return self.proof

    def start(self, p, ctx, name, wait=90):
        svc = services.load(ctx, name)
        self.did.append(f"start {svc['version']}")
        if svc["version"] in self.bad:
            raise self.bad[svc["version"]]
        self.runs = svc["image"]
        return svc

    def update(self):
        return svcupdate.update(services, pctl, self.ctx, "main")

    def rec(self):
        return services.load(self.ctx, "main")


class Says(Base):
    def test_a_valkey_says_its_version_itself(self):
        """Asked for with a key the platform's own reading does not have, every Valkey update went back (seen on a server)."""
        info = "# Server\r\nredis_version:7.2.4\r\nvalkey_version:8.1.12\r\nused_memory:1\r\n"
        with mock.patch.object(services, "_vk", lambda p, ctx, svc, *a: info if a == ("INFO",) else "3"):
            self.assertEqual(svcupdate._version(services, pctl, self.ctx, {"kind": "valkey", "name": "cache"}), "8.1.12")


class Update(Base):
    def test_backup_proof_in_the_new_engine_then_the_swap(self):
        r = self.update()
        self.assertEqual(self.did, [f"pull {NEW[-4:]}", "backup", f"drill {NEW[-4:]}", "stop", "rm", f"start {VERSION}"])
        self.assertEqual((r["updated"], r["was"], r["runs"]), (True, "17.10", VERSION))
        rec = self.rec()
        self.assertEqual((rec["image"], rec["version"], rec["updated"]["before"]), (NEW, VERSION, {"image": OLD, "version": "17.10"}))
        self.assertEqual(rec["last_backup"]["ts"], "2026-12-22T03:00:00Z")            # what the backup wrote is kept
        self.assertFalse(self.update()["updated"])                                    # again: nothing to do
        self.assertEqual(self.did.count("stop"), 1)

    def test_an_image_that_is_here_already_is_not_asked_for(self):
        self.here.add(NEW)
        self.update()
        self.assertEqual(self.did[:2], ["backup", f"drill {NEW[-4:]}"])

    def test_a_backup_that_does_not_restore_in_it_stops_before_anything_is_touched(self):
        self.proof = {"ok": False, "backup": "x", "proved": [], "checks": [{"database": "shop", "ok": False, "error": "no such type"}]}
        with self.assertRaisesRegex(services.ServiceError, "shop: no such type.*still runs 17.10"):
            self.update()
        self.assertNotIn("stop", self.did)
        self.assertEqual(self.rec()["image"], OLD)

    def test_one_that_does_not_come_up_goes_back(self):
        for bad, says, dbs, why in (({VERSION: RuntimeError("not healthy")}, None, ["shop"], "not healthy"), ({}, "17.1", ["shop"], "it says it is 17.1")):
            self.did.clear()
            self.bad, self.says = bad, says
            with self.assertRaisesRegex(services.ServiceError, why + r".*it runs 17\.10 again"):
                self.update()
            self.assertEqual(self.did[-3:], ["stop", "rm", "start 17.10"])
            rec = self.rec()
            self.assertEqual((rec["image"], rec["version"], self.runs), (OLD, "17.10", OLD))
            self.assertNotIn("updated", rec)
            self.assertEqual(rec["update_failed"]["version"], VERSION)
        f, = attention.engines(pctl, self.ctx)
        self.assertEqual(f["severity"], "medium")
        self.assertIn("went back", str(f["observations"]))

    def test_a_database_that_is_not_there_afterwards_goes_back(self):
        real = services.start

        def start(p, ctx, name, wait=90):
            self.dbs = [] if self.rec()["image"] == NEW else ["shop"]
            return real(p, ctx, name, wait)
        with mock.patch.object(services, "start", start), self.assertRaisesRegex(services.ServiceError, "shop is not in it"):
            self.update()
        self.assertEqual(self.rec()["image"], OLD)

    def test_neither_comes_up_says_how_to_get_the_data_back(self):
        self.bad = {VERSION: RuntimeError("a"), "17.10": RuntimeError("b")}
        with self.assertRaisesRegex(services.ServiceError, "pctl service restore main"):
            self.update()
        self.assertEqual(self.rec()["image"], OLD)

    def test_cut_off_after_the_record_the_same_command_goes_on(self):
        with mock.patch.object(services, "start", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.update()
        self.assertEqual((self.rec()["image"], self.runs), (NEW, OLD))                  # the record moved, the container did not
        self.assertTrue(svcupdate.plan(services, pctl, self.ctx, "main")["unfinished"])
        self.did.clear()
        r = self.update()
        self.assertEqual(self.did, ["stop", "rm", f"start {VERSION}"])
        self.assertEqual((r["updated"], r["was"]), (True, "17.10"))
        self.bad = {}
        self.assertFalse(svcupdate.plan(services, pctl, self.ctx, "main")["due"])

    def test_cut_off_and_then_it_does_not_come_up_goes_back_to_the_first_one(self):
        with mock.patch.object(services, "start", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.update()
        self.bad = {VERSION: RuntimeError("not healthy")}
        with self.assertRaisesRegex(services.ServiceError, "it runs 17.10 again"):
            self.update()
        self.assertEqual((self.rec()["image"], self.runs), (OLD, OLD))

    def test_what_it_refuses(self):
        for change, why in (({"major": 16, "version": "16.4"}, "another major version"), ({"stopped": {"ts": "x"}}, "is stopped")):
            svc = {**self.rec(), **change}
            services.save(pctl, self.ctx, svc)
            with self.assertRaisesRegex(services.ServiceError, why):
                self.update()
            services.save(pctl, self.ctx, {k: v for k, v in {**svc, "major": 17, "version": "17.10"}.items() if k != "stopped"})
        with mock.patch.object(services, "drill_room", lambda *a: "a drill needs 640 MB"), self.assertRaisesRegex(services.ServiceError, "nothing was changed"):
            self.update()
        self.assertEqual(self.did, [])


class Said(Base):
    def test_the_doctor_names_the_service_and_the_command(self):
        f, = attention.engines(pctl, self.ctx)
        self.assertEqual(f["severity"], "low")
        self.assertIn(f"main: postgres 17.10, this release has {VERSION}", f["observations"])
        self.assertIn("pctl service update main", f["actions"][0]["command"])
        self.update()
        self.assertEqual(attention.engines(pctl, self.ctx), [])

    def test_another_major_version_is_a_choice_and_no_finding(self):
        services.save(pctl, self.ctx, {**self.rec(), "major": 16, "version": "16.4"})
        self.assertEqual(attention.engines(pctl, self.ctx), [])

    def test_the_drill_runs_the_image_it_is_given_and_leaves_the_record_alone(self):
        ran = []
        with mock.patch.object(services, "last_backup_manifest", lambda ctx, name: {"ts": "x", "items": []}), \
                mock.patch.object(services, "stored_in", lambda p, ctx, man: {}), \
                mock.patch.object(pctl, "run", lambda cmd, **k: ran.append(cmd) or done()):
            REAL_DRILL(pctl, self.ctx, "main", image=NEW)
        used = {a for c in ran for a in c if a.startswith("docker.io/")}
        self.assertEqual((used, self.rec()["image"]), ({NEW}, OLD))


REAL_DRILL = services.drill

if __name__ == "__main__":
    unittest.main()
