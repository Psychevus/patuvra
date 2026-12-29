"""Ending a data service, and emptying one, when it is cut off half way or its backup is not where the record says (DR-23).

Up to 0.25 `service delete --purge` believed the record of the last backup (its text said restic had verified it), a purge
that stopped after the volume was gone could not be repeated, and a `reset` that stopped there wanted a backup of an engine
that no longer existed."""
import json
import unittest
from pathlib import Path
from unittest import mock

import test_service_restore as R
from test_service_restore import VOL, done, pctl, services

import supabase  # noqa: E402

SNAP = "a" * 64


class Purge(R.Base):
    def setUp(self):
        super().setUp()
        self.service("main", "postgres", last_backup={"ts": pctl.iso(), "ok": True})
        self.backups({"ts": pctl.iso(), "roles_snapshot": None})
        self.volumes = {VOL}
        self.held, self.answers = [SNAP], 0
        m = mock.patch.object(services, "bound_apps", lambda ctx, name, p: [])
        m.start()
        self.addCleanup(m.stop)

    def run_(self, cmd, **kw):
        if cmd[:2] == ["restic", "snapshots"]:
            return done(json.dumps([{"id": x} for x in self.held]), self.answers, "Fatal: unable to open repository")
        if cmd[:3] == ["docker", "volume", "rm"] and cmd[3] not in self.volumes and kw.get("check", True):
            raise pctl.PctlError(f"command failed (1): no such volume: {cmd[3]}")
        return super().run_(cmd, **kw)

    def purge(self):
        return services.delete(pctl, self.ctx, "main", "main", purge=True)

    def test_the_repository_is_asked_whether_it_holds_the_backup(self):
        for held, answers, why in (([], 0, "does not hold its last backup .aaaaaaaa"), ([SNAP], 1, "could not be asked")):
            self.held, self.answers = held, answers
            with self.assertRaisesRegex(services.ServiceError, "purge refused.*" + why):
                self.purge()
            self.assertEqual(self.volumes, {VOL})
            self.assertFalse(any(c[:3] == ["docker", "rm", "-f"] for c in self.ran), "nothing was touched")
        self.held, self.answers = [SNAP], 0
        self.assertIsNone(self.purge()["volume"])
        self.assertEqual(self.volumes, set())

    def test_an_engine_nobody_used_can_be_purged(self):
        """No database, so no dump: its backup is the roles, and they are asked for."""
        self.backups({"ts": pctl.iso(), "items": [], "roles_snapshot": SNAP})
        self.held = []
        with self.assertRaisesRegex(services.ServiceError, "does not hold its last backup"):
            self.purge()
        self.held = [SNAP]
        self.assertEqual(self.purge()["deleted"], "main")

    def test_a_purge_that_was_cut_off_goes_on(self):
        real = Path.rename

        def cut(f, to):                                                      # after the credentials, before the record
            real(f, to)
            raise KeyboardInterrupt
        with mock.patch.object(Path, "rename", cut), self.assertRaises(KeyboardInterrupt):
            self.purge()
        self.assertEqual(self.volumes, set())
        rec = services.load(self.ctx, "main")
        rec["last_backup"]["ts"] = "2026-01-01T00:00:00Z"                    # found days later: no engine can make a new one
        services.save(pctl, self.ctx, rec)
        gone = Path(self.purge()["record"]).name
        self.assertIsNone(services.load(self.ctx, "main"))
        self.assertTrue((services.secret_dir(self.ctx) / gone / "admin.age").exists())      # one name for both, however often it was cut off

    def test_what_a_purge_asked_a_backup_for_comes_back_from_it(self):
        """Three messages said "to start over: delete --purge, then restore"; restore then said that the volume was kept, and with
        its credentials removed no command could put the backup back."""
        keys = services.secret_dir(self.ctx)
        gone = Path(self.purge()["record"])
        self.assertFalse((keys / "main").exists())
        with self.assertRaisesRegex(services.ServiceError, "is gone. Its last backup: pctl service restore main"):
            self.restore(kept=True)
        res = self.restore()
        self.assertEqual((res["ok"], self.started[0], self.volumes), (True, "main", {VOL}))
        self.assertTrue((keys / "main/roles/shop_production.age").exists())                 # the apps' own passwords, not new ones
        self.assertFalse(gone.exists() or (keys / gone.name).exists())
        self.assertNotIn("purging", services.load(self.ctx, "main"))                        # the next purge asks for a backup again
        self.held = []
        with self.assertRaisesRegex(services.ServiceError, "purge refused"):
            self.purge()

    def test_a_restore_that_fails_leaves_the_service_deleted(self):
        gone, keys = Path(self.purge()["record"]), services.secret_dir(self.ctx)
        for why, frm in (("no complete backup from", "2020-01-01"), ("is not what the backup recorded", None)):
            self.checks = [{"database": "shop", "ok": False, "why": "rows"}]
            with self.assertRaisesRegex(services.ServiceError, why):
                self.restore(frm=frm)
            self.assertTrue((gone / "service.json").exists() and (keys / gone.name / "admin.age").exists())
            self.assertIsNone(services.load(self.ctx, "main"))
            self.assertFalse((keys / "main").exists() or self.volumes)
        self.checks = [{"database": "shop", "ok": True}]
        self.assertTrue(self.restore()["ok"])

    def test_everything_that_stays_is_named(self):
        """Up to 0.26 the first volume alone was: the files of a plane's users stayed on the disk, and nothing said so."""
        more = {VOL, "paas-svc-main-wal", "paas-svc-main-data-before-20261224t154825z"}
        real, names = self.run_, " ".join(sorted(more))

        def run_(cmd, **kw):
            if cmd[:3] == ["docker", "volume", "ls"]:
                return done("\n".join(more) + "\n" if cmd[-1] == "label=paas.service-name=main" else "not-ours\n")
            return real(cmd, **kw)
        with mock.patch.object(pctl, "run", run_):
            with self.assertRaisesRegex(services.ServiceError, "pctl service delete main --confirm main .*its data is kept, in " + ", ".join(sorted(more))):
                services.delete(pctl, self.ctx, "main", "")
            rec = services.load(self.ctx, "main")
            services.save(pctl, self.ctx, {**rec, "last_backup": {}})
            with self.assertRaisesRegex(services.ServiceError, f"then docker volume rm {names}$"):
                self.purge()
            got = services.delete(pctl, self.ctx, "main", "main")
        self.assertEqual((got["volume"], got["next"]), (VOL, ["pctl service restore main --kept  (brings it back)",
                                                              f"docker volume rm {names}  (its data, once nobody needs it)"]))
        self.assertNotIn(["docker", "volume", "rm", VOL], self.ran)


class Reset(R.Base):
    def test_a_reset_that_was_cut_off_goes_on_without_a_second_backup(self):
        self.service("plane", "supabase", databases={})
        self.volumes = set(supabase.volumes(self.svc).values())
        taken, ready = [], []

        def init(*a, **k):
            if not ready:
                raise KeyboardInterrupt
        with mock.patch.object(services, "bound_apps", lambda ctx, name, p: []), mock.patch.object(supabase, "init_engine", init), \
                mock.patch.object(services, "backup", lambda *a: taken.append(1) or {"ok": True, "ts": "2026-12-22T03:00:00Z", "seconds": 3}), \
                mock.patch.object(supabase, "stop_components", lambda *a: None), mock.patch.object(supabase, "remove_components", lambda *a: None):
            with self.assertRaises(KeyboardInterrupt):
                services.reset(pctl, self.ctx, "plane", "plane")
            self.volumes.discard(supabase.volumes(self.svc)["config"])         # and the first run had not made this one again
            ready.append(1)
            r = services.reset(pctl, self.ctx, "plane", "plane")
        self.assertEqual((taken, r["backup"]["ts"]), ([1], "2026-12-22T03:00:00Z"))
        rec = services.load(self.ctx, "plane")
        self.assertNotIn("resetting", rec)
        self.assertEqual(rec["last_reset"]["backup_ts"], "2026-12-22T03:00:00Z")


if __name__ == "__main__":
    unittest.main()
