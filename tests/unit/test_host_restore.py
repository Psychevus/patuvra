"""The recovery kit (pctl/recoverykit.py) and a whole server restored from it (pctl/hostrestore.py).

Until 0.25 the kit left out keys the platform needs (the one that signs the desired state, deploy keys, Bridge's users),
counted as "off this server" while its only copy lay on it (DR-16), and a new machine was put together by hand from a
page of restic commands (DR-03, DR-05). The real thing, with restic, Docker and the engines, is
poc/lost-server-guest.sh."""
import io
import json
import os
import sys
import tarfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import asroot  # noqa: E402
from test_backuprun import SNAP, Server, done, pctl  # noqa: E402

import backuprun  # noqa: E402
import backupstate  # noqa: E402
import clock  # noqa: E402
import brokeraccess  # noqa: E402
import hostrestore  # noqa: E402
import lostdata  # noqa: E402
import recovery  # noqa: E402
import recoverykit  # noqa: E402
import resticcmd  # noqa: E402
import services  # noqa: E402
import succession  # noqa: E402
import svcrestore  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


def dump(n, at, service, file, *tags):
    return {"id": str(n) * 64, "time": at, "paths": [f"/services/{service}/{file}"], "tags": [f"svc:{service}", *tags]}


# two nights of a release before 0.26, after its files: the roles, then each database; a store; a plane
DUMPS = [dump(4, "2026-12-02T03:01:00Z", "main", "shop.dump", "db:shop"), dump(5, "2026-12-02T03:00:50Z", "main", "blog.dump", "db:blog"),
         dump(6, "2026-12-02T03:00:40Z", "main", "roles.sql"), dump(7, "2026-12-02T03:00:30Z", "cache", "dump.rdb"),
         dump(8, "2026-12-02T03:05:00Z", "plane", "data.sql", "sb:data"), dump(9, "2026-12-02T03:04:00Z", "plane", "roles.sql", "sb:roles"),
         dump("a", "2026-12-01T03:01:00Z", "main", "shop.dump", "db:shop"), dump("b", "2026-12-01T03:00:40Z", "main", "roles.sql"),
         dump("c", "2026-12-01T03:00:30Z", "cache", "dump.rdb")]
PW, ID = "correct horse battery staple\n", "AGE-SECRET-KEY-TEST\n"


class Kit(Server):
    def setUp(self):
        super().setUp()
        self.keys = self.t / "keys"
        for name, data in {"restic.pass": PW, "host.agekey": ID, "state-signing": "SIGN", "state-signing.pub": "pub",
                           "deploy/shop": "DEPLOY", "users/users.json": "{}", "standby/client.key": "PAIR", "tls/x.pem": "T",
                           ".hidden": "no"}.items():
            f = self.keys / name
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(data)
        (self.keys / "link").symlink_to("/etc/hostname")
        self.ctx.p["age_identity"] = str(self.keys / "host.agekey")
        self.uses(self.keys / "restic.pass")

    def uses(self, password: Path):
        (self.t / "backup.env").write_text(f"RESTIC_REPOSITORY=r\nRESTIC_PASSWORD_FILE={password}\n")

    def kit(self, code="AAAA-BBBB-CCCC"):
        data, digest = recoverykit.pack(pctl, self.ctx, code=code)
        f = self.t / "kit.tgz"
        f.write_bytes(data)
        return f, digest

    def test_it_holds_every_key_a_new_machine_needs_and_says_what_it_leaves_out(self):
        f, _ = self.kit()
        with tarfile.open(f) as tar:
            names = tar.getnames()
            readme = tar.extractfile("RECOVERY.md").read().decode()
        for want in ("keys/restic.pass", "keys/host.agekey", "keys/state-signing", "keys/deploy/shop", "keys/users/users.json",
                     "etc/backup.env", "etc/platform.toml"):
            self.assertIn(want, names)
            self.assertIn(f"- {want}\n", readme)
        self.assertFalse([n for n in names if "standby" in n or "tls" in n or "link" in n or "hidden" in n])
        self.assertIn("pctl recovery restore --kit kit.tgz", readme)
        self.assertIn("recovery-kit --confirm AAAA-BBBB-CCCC", readme)
        self.assertIn("keys/standby", readme.split("Not in it:")[1])

    def test_the_password_in_it_is_the_one_the_backups_have(self):
        """Another file named in backup.env: the kit was made without a word, and opened nothing when the server was lost."""
        other = self.t / "restic.txt"
        other.write_text("another\n")
        self.uses(other)
        with self.assertRaises(pctl.PctlError) as e:
            self.kit()
        self.assertIn(str(other), str(e.exception))
        self.assertIn("RESTIC_PASSWORD_FILE", e.exception.hint)
        other.write_text(PW.strip())                                                  # the same password, kept twice
        self.kit()
        (self.t / "backup.env").write_text("RESTIC_REPOSITORY=r\nRESTIC_PASSWORD=inline\n")          # it is in the kit, in backup.env
        self.kit()

    def test_a_kit_that_restored_this_server_is_one_that_opens(self):
        self.patch(pctl, "backup_facts", lambda ctx: {"configured": True, "key_digests": recoverykit.key_digests(ctx)})
        recoverykit.used(pctl, self.ctx)
        st = pctl.backup_status(self.ctx)
        self.assertEqual((st["keys_escrowed"], st["recovery_kit"]["restored_with"]), (True, True))
        pctl.backup_note(self.ctx, "kit", digests=recoverykit.key_digests(self.ctx), encrypted_to="passphrase", made="2026-12-01T00:00:00Z", code="x")
        recoverykit.used(pctl, self.ctx)                                               # made before the backup, confirmed after it
        kit = pctl.backup_status(self.ctx)["recovery_kit"]
        self.assertEqual((kit["encrypted_to"], kit["made"], bool(kit["confirmed"])), ("passphrase", "2026-12-01T00:00:00Z", True))

    def test_a_login_does_not_ask_for_a_new_kit_and_a_new_key_does(self):
        _f, a = self.kit()
        (self.keys / "users" / "users.json").write_text('{"changed": 1}')
        self.assertEqual(self.kit()[1], a)
        (self.keys / "deploy" / "blog").write_text("NEW")
        self.assertNotEqual(self.kit()[1], a)

    def test_it_counts_after_its_code_was_typed_back_and_not_before(self):
        self.patch(pctl, "backup_facts", lambda ctx: {"configured": True, "key_digests": recoverykit.key_digests(ctx)})
        with self.assertRaises(pctl.PctlError):
            recoverykit.confirm(pctl, self.ctx, "x")                                   # there is none
        out = self.t / "kit.age"

        def age(cmd, input=None, **kw):
            Path(cmd[cmd.index("-o") + 1]).write_bytes(input)
            return done()
        import vault_restore
        with mock.patch.object(recoverykit.subprocess, "run", age), \
             mock.patch.object(vault_restore, "parse_recipient", lambda t: {"recipient": t}):
            recoverykit.create(pctl, self.ctx, "age1" + "q" * 58, False, out)
        with tarfile.open(out) as tar:
            code = tar.extractfile("RECOVERY.md").read().decode().split("--confirm ")[1].split()[0]
        st = pctl.backup_status(self.ctx)
        self.assertEqual((st["keys_escrowed"], st["kit_unconfirmed"], st["keys_changed_since_kit"]), (False, True, False))
        self.assertNotIn(code, json.dumps(pctl.backup_record(self.ctx)))                # its hash, not itself
        with self.assertRaises(pctl.PctlError):
            recoverykit.confirm(pctl, self.ctx, code[:-1] + ("A" if code[-1] != "A" else "B"))
        r = recoverykit.confirm(pctl, self.ctx, code)
        self.assertIn(str(out), r["next"])                                             # still here: say so
        self.assertTrue(pctl.backup_status(self.ctx)["keys_escrowed"])
        (self.keys / "restic.pass").write_text("rotated\n")
        self.assertFalse(pctl.backup_status(self.ctx)["keys_escrowed"])

    def test_a_kit_goes_into_a_directory_of_its_own_and_nothing_else_does(self):
        f, _ = self.kit()
        got = recoverykit.unpack(pctl, f, self.t / "out")
        self.assertEqual((self.t / "out" / "keys" / "restic.pass").read_text(), PW)
        self.assertEqual(os.stat(got["keys/restic.pass"]).st_mode & 0o777, 0o400)
        for i, (name, kind) in enumerate((("../../evil", tarfile.REGTYPE), ("keys/../../evil", tarfile.REGTYPE), ("/etc/cron.d/x", tarfile.REGTYPE),
                                          ("keys/x", tarfile.SYMTYPE), ("keys/x", tarfile.LNKTYPE), ("bin/x", tarfile.REGTYPE))):
            bad = self.t / f"bad{i}.tgz"
            with tarfile.open(bad, "w:gz") as tar:
                ti = tarfile.TarInfo(name)
                ti.type, ti.linkname, ti.size = kind, "/etc/passwd", 1 if kind == tarfile.REGTYPE else 0
                tar.addfile(ti, io.BytesIO(b"x"))
            with self.assertRaises(pctl.PctlError, msg=name):
                recoverykit.unpack(pctl, bad, self.t / f"o{i}")
        self.assertFalse((self.t.parent / "evil").exists())
        enc = self.t / "kit.age"
        enc.write_bytes(b"age-encryption.org/v1\n")
        with self.assertRaisesRegex(pctl.PctlError, "decrypt it first"):
            recoverykit.unpack(pctl, enc, self.t / "o9")


def point(**kw) -> dict:
    return {"v": 1, "id": "rp-20261222T031502Z-1a2b3c4d", "ts": "2026-12-22T03:15:02Z", "status": "complete", "missing": [],
            "releases": {"shop/production": {"release": "a" * 64, "images": []}}, "services": {}, "remap_base": None, "ids": {},
            "files": {"snapshot": SNAP, "paths": [], "sqlite": []}, "images": {}, "_snapshot": "p", **kw}


class Which(Server):
    """Which recovery point a new machine takes."""
    def stored(self, *pts, months=None):
        self.patch(recovery, "stored", lambda p, ctx, env, **_: list(pts) if months is None else months.get(env["RESTIC_REPOSITORY"], []))
        self.patch(pctl, "backup_env", lambda ctx: {"RESTIC_REPOSITORY": "r"})

    def find(self, want=None):
        return hostrestore.find(pctl, self.ctx, want)[0]["id"]

    def test_the_newest_complete_one(self):
        self.stored(point(id="rp-3", status="partial", missing=[{"part": "service:main"}]), point(id="rp-2"), point(id="rp-1"))
        self.assertEqual(self.find(), "rp-2")
        self.assertEqual(self.find("rp-3"), "rp-3")                    # a person may name one that is not whole
        with self.assertRaisesRegex(pctl.PctlError, "no recovery point 'rp-9'"):
            self.find("rp-9")

    def test_none_is_complete(self):
        self.stored(point(id="rp-3", status="partial", missing=[{"part": "service:main"}]))
        with self.assertRaises(pctl.PctlError) as c:
            self.find()
        self.assertIn("service:main", str(c.exception))
        self.assertIn("pctl recovery restore rp-3", c.exception.hint)

    def test_early_in_a_month_the_one_of_last_month(self):
        months = {}
        self.stored(months=months)
        self.patch(pctl, "backup_env", lambda ctx: {"RESTIC_REPOSITORY": "x", "RESTIC_EPOCH": "monthly", "RESTIC_REPOSITORY_BASE": "b"})
        asked = [e["RESTIC_REPOSITORY"] for e in hostrestore.months(pctl, self.ctx)]
        self.assertEqual((len(asked), len(set(asked))), (6, 6))
        months[asked[1]] = [point(id="rp-old")]
        pt, env = hostrestore.find(pctl, self.ctx, None)
        self.assertEqual((pt["id"], env["RESTIC_REPOSITORY"]), ("rp-old", asked[1]))

    def test_a_repository_of_025_has_no_points_and_its_newest_files_do(self):
        self.stored()

        def run(cmd, **kw):
            return done(json.dumps([{"id": "1" * 64, "time": "2026-12-01T03:00:00Z", "paths": ["/a"], "tags": ["paas"]},
                                    {"id": "3" * 64, "time": "2026-12-02T04:00:00.123456789+03:30", "paths": ["/a"], "tags": ["paas"]},        # 00:30 UTC
                                    {"id": "2" * 64, "time": "2026-12-01T22:00:00.123456789-05:00", "paths": ["/a"], "tags": ["paas", "manifest-x"]},  # 03:00 UTC
                                    *DUMPS]))
        self.patch(pctl, "run", run)
        pt = hostrestore.find(pctl, self.ctx, None)[0]
        self.assertEqual((pt["id"], pt["ts"], sorted(pt["dumps"])), ("snapshot-22222222", "2026-12-02T03:00:00Z", ["cache", "main", "plane"]))
        res = hostrestore.plan(pctl, self.ctx, pt, {})
        said = hostrestore._said(res)
        for part in ("databases: cache (2026-12-02T03:00:30Z), main (2026-12-02T03:01:00Z), plane (the last one its records name; there is one of 2026-12-02T03:05:00Z)",
                     "missing:   images: those versions saved none", "the accounts of Bridge"):
            self.assertIn(part, said)
        self.assertNotIn("those versions", hostrestore._said(hostrestore.plan(pctl, self.ctx, point(), {})))
        for want, which, main in (("snapshot-2222", "snapshot-22222222", "2026-12-02T03:01:00Z"), ("2026-12-01", "snapshot-11111111", "2026-12-01T03:01:00Z"),
                                  ("2026-12-02T00:3", "snapshot-33333333", "2026-12-02T03:01:00Z")):      # another night, by the name the plan gives it or by its time
            pt = hostrestore.find(pctl, self.ctx, want)[0]
            self.assertEqual((pt["id"], pt["dumps"]["main"]["backup"]["ts"]), (which, main), want)
        for want in ("snapshot-9", "2026-11", "x"):
            with self.assertRaisesRegex(pctl.PctlError, "no recovery point"):
                self.find(want)

    def test_a_server_that_went_back_to_a_version_without_them(self):
        """The last point was of the day of the way back. A restore took it, weeks of younger backups in the same repository or not, and named no other."""
        def files(n, at):
            return {"id": n * 64, "time": at, "paths": ["/a"], "tags": ["paas"]}
        snaps: list = []
        self.patch(pctl, "run", lambda cmd, **kw: done(json.dumps(snaps)))
        partial = point(id="rp-2", ts="2026-11-03T03:15:02Z", status="partial", files={"snapshot": "2" * 64, "paths": []})
        own = [files("e", "2026-11-02T03:14:00Z"), files("2", "2026-11-03T03:14:00Z")]
        self.stored(partial, point(id="rp-1", ts="2026-11-02T03:15:02Z", files={"snapshot": "e" * 64, "paths": []}))
        for more, takes in (([], "rp-1"), ([files("3", "2026-11-04T15:15:01Z")], "rp-1"), ([files("3", "2026-11-04T15:15:03Z")], "snapshot-33333333"),
                            ([files("3", "2026-12-04T03:00:00Z"), files("4", "2026-12-05T03:00:00Z")], "snapshot-44444444")):
            snaps[:] = own + more
            with self.subTest(takes, more=len(more)):
                pt = hostrestore.find(pctl, self.ctx, None)[0]
                self.assertEqual(pt["id"], takes)
                missing = "\n".join(hostrestore.plan(pctl, self.ctx, pt, {})["missing"])
                self.assertEqual("pctl recovery restore rp-1" in missing, takes != "rp-1", missing)
        for want in ("rp-1", "snapshot-eeeeeeee", "snapshot-" + "e" * 64):    # the files of a night that has a point: with all that is in it
            self.assertEqual(self.find(want), "rp-1", want)
        self.assertNotIn("last_point", hostrestore.find(pctl, self.ctx, "snapshot-3333")[0])
        self.stored(partial)                                           # nothing whole
        self.assertEqual(hostrestore.find(pctl, self.ctx, None)[0]["last_point"]["id"], "rp-2")
        for more in ([], [files("3", "2026-11-03T01:00:00Z")]):        # and nothing that went back (the other: a night of 0.25, then the upgrade): as before
            snaps[:] = own + more
            with self.assertRaisesRegex(pctl.PctlError, "no recovery point is complete"):
                self.find()


class IfLost(Server):
    """`pctl recovery show`: the first page of the runbook asks it before anything has happened. Up to 0.26 it answered
    "which one?"."""
    NEW, OLD = "rp-20261222T031502Z-1a2b3c4d", "rp-20261221T031502Z-1a2b3c4d"

    def show(self, *pts, want=None):
        for pt in pts:
            recovery._keep(pctl, self.ctx, pt)
        self.patch(pctl, "gitops_status", lambda ctx: {"repo": {"kind": "local"}})
        self.patch(pctl, "_snapshots", lambda ctx: [])
        return hostrestore.command(pctl, self.ctx, mock.Mock(action="show", point=want))

    def test_what_a_restore_would_take_and_what_is_missing(self):
        old = point(id=self.OLD, ts="2026-12-21T03:15:02Z", services={"main": {"backup": "2026-12-21T03:00:00Z"}},
                    files={"snapshot": SNAP, "paths": ["/var/lib/docker/volumes/paas.shop.production.data/_data"]},
                    images={"images": ["x@sha256:1"], "absent": ["shop@sha256:2"]})
        res, text, rc = self.show(old, point(id=self.NEW, status="partial", missing=[{"part": "service:main", "error": "no answer"}]))
        self.assertEqual((rc, res["newest"]["point"], res["survives_host_loss"], len(res["levels"])), (0, self.OLD, False, 4))
        self.assertNotIn("repository", res["newest"])
        for part in ("If this server were lost now, would it come back? No: ", "Application data                   no  missing: a complete backup: none was made yet",
                     "Complete infrastructure            no  missing: recovery kit + a drill on a second machine",
                     f"A restore takes {self.OLD}, 2026-12-21 03:15 UTC (", "apps       shop/production at aaaaaaaaaaaa", "databases  main (2026-12-21T03:00:00Z)",
                     "volumes    paas.shop.production.data", "missing    shop@sha256:2: built on the old server", f"later, and not whole: {self.NEW}",
                     "The whole server restored on another machine: never"):
            self.assertIn(part, text)

    def test_a_restore_that_was_practised_on_another_machine_counts(self):
        """The runbook asks for it every quarter and for its result to be recorded here; "a timed drill on a second machine"
        stayed missing all the same, and no level was ever proven by it."""
        self.patch(pctl, "backup_status", lambda ctx: {"configured": True, "target": {"where": "off-server"}, "keys_escrowed": True,
                                                       "last_complete": {"ts": "t"}, "last_drill": pctl.backup_record(ctx).get("drill")})
        res, text, _rc = self.show(point())
        self.assertEqual([(lv["ok"], lv["proven"]) for lv in res["levels"]], [(True, False)] * 4)
        self.assertIn("Complete infrastructure            in part  missing: a drill on a second machine", text)
        f = self.t / "restore.json"
        f.write_text(json.dumps({"ok": True, "restored": "complete", "point": self.NEW, "seconds": 840, "services_failed": {}}))
        recovery.note_drill(pctl, self.ctx, f)
        res, text, _rc = self.show()
        self.assertEqual([(lv["ok"], lv["proven"], lv["missing"]) for lv in res["levels"]], [(True, True, None)] * 4)
        self.assertRegex(text, "The whole server restored on another machine: 20.*Z ok")
        f.write_text(json.dumps({"ok": False, "restored": "partial", "services_failed": {"main": "x"}}))
        recovery.note_drill(pctl, self.ctx, f)
        self.assertFalse(any(lv["proven"] for lv in self.show()[0]["levels"]))

    def test_none_is_whole_and_none_at_all(self):
        self.assertIn("No recovery point yet: pctl backup run makes one", self.show()[1])
        _res, text, _rc = self.show(point(id=self.NEW, status="partial", missing=[{"part": "service:main", "error": "no answer"}]))
        self.assertIn(f"No recovery point is whole. The newest is {self.NEW}", text)                      # `restore` without its name refuses it
        self.assertIn("missing    service:main: no answer", text)
        self.assertNotIn("later", text)

    def test_one_of_them_by_its_name_as_before(self):
        res, text, rc = self.show(point(id=self.NEW, keys="k"), want=self.NEW[:12])
        self.assertEqual((res["id"], text, rc, "keys" in res), (self.NEW, None, 0, False))
        with self.assertRaisesRegex(pctl.PctlError, "no recovery point 'rp-9'"):
            self.show(want="rp-9")


class Restore(Server):
    """The order, and what happens when it is cut off. Every step that needs a machine is a stand-in."""
    def setUp(self):
        super().setUp()
        self.steps, self.bad, self.started = [], {}, []
        self.pt = point(services={"main": {"backup": "2026-12-22T03:00:00Z"}, "cache": {}},
                        files={"snapshot": SNAP, "sqlite": [], "paths": [str(self.ctx.state), "/var/lib/docker/volumes/paas.shop.production.data/_data"]})
        self.patch(recovery, "stored", lambda p, ctx, env, **_: [self.pt])
        self.patch(pctl, "backup_env", lambda ctx: {"RESTIC_REPOSITORY": "r"})
        self.patch(hostrestore, "in_use", lambda p, ctx: [])
        self.patch(hostrestore, "_quiet", lambda p, j, save: ["paas-reconcile.timer"])
        self.patch(hostrestore, "_resume", lambda p, units: self.started.append(units))
        self.patch(succession, "pull", lambda p, ctx: [])
        self.patch(succession, "missing_volumes", lambda p, ctx: [])
        self.patch(hostrestore, "_registry", lambda p, step, pt: None)
        for name in ("_keys", "_tree", "_volume"):
            self.patch(hostrestore, name, self.part(name))
        self.patch(svcrestore, "restore", lambda S, p, ctx, name, **kw: self.part("service " + name)() or
                   {"backup": "2026-12-22T03:00:00Z", "ok": True, "release_commands": None})
        self.patch(pctl, "boot", lambda ctx: self.part("boot")() or {"started": ["shop/production"], "failed": []})

        def run(cmd, **kw):
            if cmd[:2] == ["restic", "snapshots"]:
                return done(json.dumps([{"id": SNAP, "paths": self.pt["files"]["paths"]}]))
            return done("/var/lib/docker" if cmd[:2] == ["docker", "info"] else "")
        self.patch(pctl, "run", run)

    def part(self, name):
        def go(*a, **k):
            if name in self.bad:
                raise pctl.PctlError(self.bad[name])
            self.steps.append(name)
        return go

    def restore(self, **kw):
        return hostrestore.restore(pctl, self.fresh(), **kw)

    def fresh(self):
        """A new process: nothing of the first try is in memory."""
        self.ctx = pctl.Ctx(self.ctx.conf_path)
        return self.ctx

    ORDER = ["_keys", "_tree", "_volume", "service cache", "service main", "boot"]

    def test_keys_state_volumes_databases_and_the_apps_last(self):
        r = self.restore()
        self.assertEqual(self.steps, self.ORDER)
        self.assertEqual((r["ok"], r["restored"], r["started"]), (True, "complete", ["shop/production"]))
        self.assertEqual(self.started, [["paas-reconcile.timer"]])
        self.assertFalse(hostrestore.unfinished(self.ctx).exists())
        with self.assertRaisesRegex(pctl.PctlError, "a second restore needs a machine with nothing on it"):
            self.restore()

    def test_a_step_is_on_the_disk_before_it_counts_as_done(self):
        """restic does not wait for the disk: the power gone again, the next run went on after files that were there and empty."""
        seen = []

        def settle(p):
            seen.append((self.steps[-1], json.loads((hostrestore.work_dir(self.ctx) / "restore.json").read_text())["done"][:]))
        self.patch(hostrestore.making, "settle", settle)
        self.restore()
        self.assertEqual([s for s, _ in seen][:3], ["_keys", "_tree", "_volume"])
        self.assertEqual([d for _, d in seen][:2], [[], ["keys"]])

    def test_cut_off_anywhere_it_goes_on_and_does_nothing_twice(self):
        for n, where in enumerate(self.ORDER[:-1]):
            hostrestore.shutil.rmtree(hostrestore.work_dir(self.ctx), ignore_errors=True)
            self.steps.clear()
            self.bad = {where: "power loss"}
            try:
                self.assertFalse(self.restore()["ok"])             # a database that fails does not stop the next one
            except pctl.PctlError as e:
                self.assertIn("power loss", str(e))
            self.assertTrue(hostrestore.unfinished(self.ctx).exists(), where)
            self.assertNotIn("boot", self.steps, "no app starts on half of the data")
            self.bad = {}
            r = self.restore()
            self.assertTrue(r["ok"] and r["resumed"], where)
            self.assertEqual(sorted(self.steps), sorted(self.ORDER), where)

    def test_nothing_else_changes_the_server_meanwhile(self):
        self.bad = {"service main": "no dump"}
        r = self.restore()
        self.assertEqual((r["restored"], list(r["services_failed"])), ("partly", ["main"]))
        other = self.fresh()                                            # a reconcile, a deploy, Bridge
        with self.assertRaisesRegex(pctl.PctlError, "being restored"), pctl.locked(other):
            pass
        self.assertEqual(self.started, [[]])                            # and no timer runs again yet
        self.assertFalse(hostrestore.let_service(other, "cache"))       # only what it waits for may be restored by hand
        self.assertTrue(hostrestore.let_service(other, "main"))
        self.assertFalse(hasattr(other, "repository"))
        with pctl.locked(other, "services"):
            hostrestore.service_done(pctl, other, "main")
        self.steps.clear()
        self.assertTrue(self.restore()["ok"])
        self.assertEqual(self.steps, ["boot"])

    def test_a_service_put_back_by_hand_meanwhile_is_read_from_where_the_whole_restore_reads(self):
        """`pctl service restore NAME --from TIME`, which the restore itself advises: it asked the old server's place, which a new
        machine often does not have (that is what --repository is for)."""
        self.bad = {"service main": "no dump"}
        self.assertEqual(list(self.restore(repository="/mnt/disk/repo")["services_failed"]), ["main"])
        by_hand = self.fresh()
        self.assertTrue(hostrestore.let_service(by_hand, "main"))
        (self.t / "backup.env").write_text("RESTIC_REPOSITORY=sftp:old:/repo\nRESTIC_REPOSITORY_BASE=b\nRESTIC_EPOCH=monthly\n")
        by_hand.p["backup_env"] = str(self.t / "backup.env")
        env = backupstate.backup_env(pctl, by_hand)
        self.assertEqual((env["RESTIC_REPOSITORY"], env.get("RESTIC_EPOCH")), ("/mnt/disk/repo", None))

    def test_the_databases_of_a_night_before_026_come_back_with_its_files(self):
        """Those versions saved the files first, with the records of the night before in them: a server that was lost at noon came back with
        the databases of a day and a half ago, though last night's were in the repository."""
        was = {"ts": "2026-12-01T03:01:00Z", "ok": True, "items": [{"database": "shop", "snapshot": "a" * 64, "sha256": "x"}]}
        snaps = clock.newest_first(DUMPS, lambda s: s["time"])
        lasts = hostrestore._last_dumps(snaps, "2026-12-02T03:00:00Z")
        for name, kept, says in (
                ("main", was, "2026-12-02T03:01:00Z"), ("main", None, "2026-12-02T03:01:00Z"), ("cache", was, "2026-12-01T03:01:00Z"),
                ("cache", {**was, "items": [{"database": "dataset"}]}, "2026-12-02T03:00:30Z"), ("plane", was, "2026-12-01T03:01:00Z"),
                ("main", {**was, "items": [{"database": "shop"}, {"database": "wiki"}]}, "2026-12-01T03:01:00Z"),       # last night's was cut off
                ("main", {**was, "ts": "2026-12-02T03:01:00Z"}, "2026-12-02T03:01:00Z"), ("new", was, "2026-12-01T03:01:00Z")):
            with self.subTest(name, kept=kept):
                f = services.state_dir(self.ctx) / name / "backups.jsonl"
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text(json.dumps(kept) + "\n" if kept else "")
                self.pt["dumps"] = lasts
                hostrestore._last_backup(pctl, self.ctx, self.pt, {"name": name})
                self.assertEqual([m["ts"] for m in services.backup_manifests(self.ctx, name)][:1], [says])
                self.assertEqual(len(f.read_text().splitlines()), bool(kept) + (says != (kept or {}).get("ts")))
        self.assertEqual(lasts["main"], {"latest": "2026-12-02T03:01:00Z", "backup": {"ts": "2026-12-02T03:01:00Z", "ok": True, "roles_snapshot": "6" * 64, "items": [
            {"database": "shop", "snapshot": "4" * 64, "at": "2026-12-02T03:01:00Z", "unrecorded": True},
            {"database": "blog", "snapshot": "5" * 64, "at": "2026-12-02T03:00:50Z", "unrecorded": True}]}})
        self.assertEqual((lasts["plane"], lasts["cache"]["backup"]["items"][0]["snapshot"]), ({"latest": "2026-12-02T03:05:00Z", "backup": None}, "7" * 64))
        # a run that was cut off after its roles is none; a dump that somebody made at noon does not go with the releases these files know, and is told of
        noon = [dump("d", "2026-12-02T12:00:09Z", "main", "roles.sql"), dump("e", "2026-12-02T12:00:08Z", "main", "shop.dump", "db:shop"),
                dump("f", "2026-12-02T12:00:07Z", "main", "roles.sql"), *snaps]
        self.assertEqual(hostrestore._last_dumps(noon, "2026-12-02T03:00:00Z")["main"], lasts["main"] | {"latest": "2026-12-02T12:00:08Z"})
        cut = [dump("d", "2026-12-02T03:02:00Z", "main", "roles.sql"), *snaps]                   # begun a second time in that night
        self.assertEqual(hostrestore._last_dumps(cut, "2026-12-02T03:00:00Z"), lasts)
        self.assertEqual([hostrestore._last_dumps(snaps, f"2026-12-01T21:01:0{s}Z")["main"]["backup"]["ts"] for s in (0, 1)],
                         ["2026-12-01T03:01:00Z", "2026-12-02T03:01:00Z"])

    def test_the_state_repository_is_read_before_the_images_are_looked_for(self):
        """Its copy on the server is in no backup. What makes an image again stands in it, and the first command that a person was told
        to give, `pctl autodeploy run APP --retry`, said that there was no such app."""
        self.patch(pctl, "sync_repo", self.part("git"))
        self.patch(succession, "pull", lambda p, ctx: self.part("images")() or [])
        self.restore()
        self.assertEqual(self.steps, [*self.ORDER[:-1], "git", "images", "boot"])

    def test_one_that_cannot_be_read_holds_nothing_up(self):
        self.patch(pctl, "sync_repo", self.part("git"))
        self.bad["git"] = "commit 1a6d47a refused"
        self.assertTrue(self.restore()["ok"])

    def test_a_restore_takes_the_dumps_of_that_night(self):
        self.pt |= {"v": 0, "services": {}, "dumps": hostrestore._last_dumps(clock.newest_first(DUMPS, lambda s: s["time"]), "2026-12-02T03:00:00Z")}
        took = {}
        self.patch(svcrestore, "restore", lambda S, p, ctx, name, frm, **kw: took.update({name: (frm, S.backup_manifests(ctx, name)[0]["ts"])}) or
                   {"backup": "x", "ok": True})
        self.restore()
        self.assertEqual(took, {"main": ("latest", "2026-12-02T03:01:00Z"), "cache": ("latest", "2026-12-02T03:00:30Z")})

    def test_after_backups_made_before_026_what_they_do_not_hold_is_said(self):
        self.pt |= {"v": 0, "services": {}, "dumps": {n: {"latest": f"2026-12-22T{at}:00Z"} for n, at in (("main", "03:01"), ("cache", "02:59"), ("gone", "09:00"))}}
        self.patch(services, "load", lambda ctx, name: None if name == "gone" else {"name": name, "restored": {"backup": "2026-12-22T03:00:00Z"}})
        self.patch(succession, "pull", lambda p, ctx: ["shop/production: 127.0.0.1:5000/shop (it was in the old server's own registry ...)"])
        self.patch(pctl, "boot", lambda ctx: {"started": [], "failed": ["shop/production: No such image"]})
        r = self.restore()
        self.assertEqual((r["restored"], r["younger_dumps"]), ("data", {"main": "2026-12-22T03:01:00Z"}))
        said = "\n".join(r["next"])
        self.assertIn("Then pctl boot, which fetches them", said)
        self.assertIn("main (of 2026-12-22T03:01:00Z): a younger dump", said)
        self.assertEqual(said.count("Backups made before 0.26"), 1)
        self.assertNotIn("reconcile", said)
        doc = (ROOT / "docs" / "runbooks" / "disaster-recovery.md").read_text()
        self.assertIn("\n## Backups made before 0.26\n", doc)

    def test_a_service_that_had_ended_when_the_whole_was_cut_off_is_not_begun_again(self):
        """Between the end of a service's restore and the line that says so: "its volume exists, and a restore never writes
        over data" for good (NEW-10)."""
        import services
        import svcrestore
        old = {"name": "main", "restored": {"ts": "2026-12-01T00:00:00Z", "backup": "older"}}
        new = {"name": "cache", "restored": {"ts": "2026-12-22T10:00:01Z", "backup": "B"}}
        half = {"name": "shop", "restored": {"ts": "2026-12-22T10:00:02Z", "backup": "B"}}
        begun = []
        self.patch(services, "all_services", lambda ctx: [old, new, half])
        self.patch(svcrestore, "unfinished", lambda ctx, name: {"whole": True} if name == "shop" else None)
        self.patch(svcrestore, "restore", lambda S, p, ctx, name, **k: begun.append(name) or {"backup": "B", "ok": True})
        j, said = {"done": [], "started": "2026-12-22T10:00:00Z"}, []
        got = hostrestore._services(pctl, self.ctx, {}, j, None, lambda sid, do, say: said.append(say(do())), False, "root")
        self.assertEqual((begun, got, said), (["main", "shop"], {}, ["service main from B", "service cache from B", "service shop from B"]))

    def test_apps_that_do_not_start_do_not_undo_the_data(self):
        self.bad = {"boot": "edge did not start"}
        r = self.restore()
        self.assertEqual((r["restored"], r["ok"], r["apps_failed"]), ("data", False, ["edge did not start"]))
        self.assertFalse(hostrestore.unfinished(self.ctx).exists())     # pctl boot may run now
        self.assertIn("pctl boot", r["next"][0])

    UNITS = ["paas-reconcile.timer", "paas-backup.timer", "paas-console.socket", "paas-tunnel.service", "paas-wg.socket",
             "paas-standby-ship.timer", "paas-proof.timer", "../../etc/x.timer"]

    def test_the_automation_of_the_lost_server_is_on_again_and_its_doors_are_not(self):
        on = []
        self.patch(pctl, "run", lambda cmd, _run=pctl.run, **kw: on.append(cmd[3]) if cmd[:3] == ["systemctl", "enable", "--now"] else _run(cmd, **kw))
        self.pt["units"] = self.UNITS
        r = self.restore()
        self.assertEqual(on, ["paas-reconcile.timer", "paas-backup.timer", "paas-console.socket", "paas-proof.timer"])
        self.assertTrue(any("systemctl enable --now paas-tunnel.service" in x for x in r["next"]), r["next"])

    def test_no_start_starts_nothing_that_deploys_or_runs_jobs(self):
        """A drill beside the live server: the restored timers would deploy, run its jobs and write to its bucket."""
        on = []
        self.patch(pctl, "run", lambda cmd, _run=pctl.run, **kw: on.append(cmd) if cmd[0] == "systemctl" else _run(cmd, **kw))
        self.pt["units"] = self.UNITS
        r = self.restore(start=False)
        self.assertEqual((r["ok"], on, self.started), (True, [], [[]]))
        self.assertNotIn("boot", self.steps)
        self.assertIn("pctl boot; then systemctl enable --now paas-backup.timer paas-console.socket paas-proof.timer paas-reconcile.timer",
                      r["next"][0])

    def test_the_old_servers_standby_is_not_this_ones(self):
        """Its settings came back and its key did not: with a lease the restored server stopped its own apps within minutes."""
        import standby
        self.ctx.p["age_identity"] = str(self.t / "etc" / "keys" / "host.agekey")
        self.patch(standby, "etc_dir", lambda ctx: self.t / "etc")
        shipped, docker = self.ctx.state / "standby" / "ship.json", self.ctx.state / lostdata.STATE

        def tree(p, ctx, *a):
            for f, d in ((standby.conf_path(ctx), {"host": "198.51.100.7", "lease_seconds": 600}), (shipped, {"etc": {"ok": True}}),
                         (docker, {"id": "the old one's", "away": {"since": "x"}})):
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text(json.dumps(d))
        self.patch(hostrestore, "_tree", tree)
        r = self.restore()
        self.assertEqual((r["ok"], standby.conf_path(self.ctx).exists(), shipped.exists()), (True, False, False))
        self.assertFalse(docker.exists(), "nor is its Docker the old one's: every pass would do nothing but wait for that")
        self.assertTrue(any("sudo pctl standby pair 198.51.100.7" in x for x in r["next"]), r["next"])
        self.assertFalse(standby.primary_status(pctl, self.ctx)["paired"])

    def test_which_jobs_the_lost_server_ran_after_the_backup_is_not_known(self):
        """The night's jobs looked missed after a restore, and those with catch_up ran a second time (J-01 of the review of 0.27.0)."""
        f = self.ctx.state / "jobs" / "tick.json"

        def tree(p, ctx, *a):
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(json.dumps({"minute": 100, "at": "x", "host": "the old one"}))
        self.patch(hostrestore, "_tree", tree)
        self.assertTrue(self.restore()["ok"])
        self.assertEqual(json.loads(f.read_text()), {"minute": 100, "at": "x", "host": "a copy"})

    def test_the_record_of_the_backups_is_of_the_night_it_was_restored_from(self):
        """The record in a backup is that of the night before: the newest backup was called a day too old, or "none yet"."""
        self.patch(pctl, "backup_facts", lambda ctx: {"configured": True, "target": {"where": "off-server"}})
        pctl.backup_note(self.ctx, "run", ts="2026-12-21T03:15:00Z", ok=False, status="partial", failed=[{"part": "service:main", "error": "x"}],
                         last_ok={"ts": "2026-12-20T03:15:00Z", "snapshot": "old"})
        self.assertTrue(self.restore()["ok"])
        st = pctl.backup_status(self.ctx)
        self.assertEqual((st["last_run"]["ts"], st["last_run"]["ok"], st["last_run"]["point"]), (self.pt["ts"], True, self.pt["id"]))
        self.assertEqual(st["last_complete"], {"ts": self.pt["ts"], "snapshot": SNAP})
        self.assertEqual((st["last_drill"]["ok"], st["last_drill"]["source"], st["last_drill"]["snapshot"]), (True, recovery.WHOLE, self.pt["id"]))

    def test_an_incomplete_point_is_not_called_a_complete_backup(self):
        self.patch(pctl, "backup_facts", lambda ctx: {"configured": True})
        self.pt.update(status="partial", missing=[{"part": "service:ops", "error": "gone"}])
        self.assertTrue(self.restore(point=self.pt["id"])["ok"])
        st = pctl.backup_status(self.ctx)
        self.assertEqual((st["last_run"]["ok"], st["last_run"]["failed"][0]["part"], st["last_complete"]), (False, "service:ops", None))

    def test_apps_that_did_not_start_are_no_proof(self):
        self.bad = {"boot": "edge did not start"}
        self.restore()
        self.assertIsNone(pctl.backup_status(self.ctx)["last_drill"])

    def test_a_snapshot_with_strange_paths_is_not_restored(self):
        """Nor when the point beside it, out of the same repository, calls them directories that were granted."""
        for bad in ("/etc/cron.d", "/root/.ssh"):
            self.pt["files"]["paths"], self.pt["files"]["host_dirs"] = [str(self.ctx.state), bad], [bad]
            with self.assertRaisesRegex(pctl.PctlError, bad):
                self.restore()
            self.assertNotIn("_tree", self.steps)

    def test_what_the_kit_does_not_know_of_the_lost_server_comes_back(self):
        """Docker's directory had another number there; the state repository and a granted directory are younger than the kit."""
        self.pt["files"]["paths"] = [str(self.ctx.state), "/var/lib/docker/700000.700000/volumes/paas.shop.production.data/_data",
                                     "/srv/git/state.git", "/srv/media"]
        self.assertTrue(self.restore()["ok"])
        self.assertEqual(self.steps, self.ORDER)

    def test_a_database_as_it_was_read_is_said_and_holds_nothing_up(self):
        """One app's odd directory ended the restore of the whole server, at the same place in every try."""
        db = self.pt["files"]["paths"][1] + "/app.db"

        def volume(p, ctx, env, snap, path, name, pt, lite, torn):
            self.steps.append("_volume")
            torn[db] = "app.db is a link"
        self.patch(hostrestore, "_volume", volume)
        self.bad = {"service cache": "power loss", "service main": "power loss"}
        self.assertEqual(self.restore()["sqlite_as_read"], {db: "app.db is a link"})
        self.bad = {}
        r = self.restore()                                              # the volume is not restored again, and it is still true
        self.assertEqual((r["ok"], r["restored"], r["started"], r["sqlite_as_read"]), (False, "data", ["shop/production"], {db: "app.db is a link"}))
        self.assertIn(f"{db}: as it was read while its app wrote it", " ".join(r["next"]))
        self.assertIsNone(pctl.backup_status(self.ctx)["last_drill"], "that was no whole restore")

    def test_a_server_that_has_something_is_not_overwritten(self):
        self.patch(hostrestore, "in_use", lambda p, ctx: ["shop/production"])
        with self.assertRaisesRegex(pctl.PctlError, "not empty"):
            self.restore()
        self.assertFalse(hostrestore.unfinished(self.ctx).exists())

    def test_the_plan_changes_nothing(self):
        kit = self.t / "kit.tgz"
        unpacked = []
        self.patch(recoverykit, "unpack", lambda p, src, dst: (dst.mkdir(parents=True), unpacked.append(dst)))
        args = mock.Mock(action="restore", point=None, kit=kit, repository=None, yes=False)
        got, text, rc = hostrestore.command(pctl, self.fresh(), args)
        self.assertEqual((rc, got["point"], self.steps), (0, self.pt["id"], []))
        self.assertIn("Nothing was changed", text)
        self.assertFalse(unpacked[0].exists())                          # the keys do not stay behind
        self.assertFalse(hostrestore.unfinished(self.ctx).exists())


class ProofInWords(unittest.TestCase):
    def test_nothing_due_is_said_and_a_failure_stands_out(self):
        self.assertIn("nothing is due", hostrestore._proof({"proved": [], "failed": [], "skipped": {}}))
        self.assertEqual(hostrestore._proof({"proved": ["files", "db"], "failed": ["ops: no such file"], "skipped": {"cache": "no memory"}}),
                         "proven:  files, db\nFAILED:  ops: no such file\nskipped: cache: no memory")


class TheDirectoryItself(unittest.TestCase):
    """`restic restore SNAP:dir --target X` leaves X as it is: an app whose user owned its volume's root could read all of
    its files on the new server and create none (found by poc/lost-server-guest.sh, SQLite: "readonly database")."""
    def put(self, dst, *nodes):
        calls = []

        def run(cmd, **kw):
            calls.append(cmd)
            return done("\n".join(json.dumps(n) for n in ({"struct_type": "snapshot", "paths": ["/v"]}, *nodes)) if cmd[1] == "ls" else "")
        resticcmd.put_tree(SimpleNamespace(run=run, PctlError=pctl.PctlError), {}, SNAP, "/v/_data", str(dst), "--sparse")
        return calls

    @asroot.needed("changes owners")
    def test_a_volumes_root_is_its_apps_again(self):
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            node = {"type": "dir", "path": "/v/_data", "uid": 110001, "gid": 110002, "mode": (1 << 31) | (1 << 22) | 0o770}
            calls = self.put(t, {"type": "dir", "path": "/v/_data/sub", "uid": 5, "gid": 5, "mode": 0o700}, node)
            st = os.stat(t)
            self.assertEqual((st.st_uid, st.st_gid, st.st_mode & 0o7777), (110001, 110002, 0o2770))
            self.assertEqual(calls[0], ["restic", "restore", f"{SNAP}:/v/_data", "--target", t, "--sparse"])

    def test_a_snapshot_that_does_not_say_is_an_error(self):
        import tempfile
        with tempfile.TemporaryDirectory() as t, self.assertRaisesRegex(pctl.PctlError, "whose directory /v/_data was"):
            self.put(t)


class Databases(Server):
    """The whole copy of each SQLite file goes where the plain one lies, in a volume and in a directory given to an app."""
    def setUp(self):
        super().setUp()
        self.stage = backuprun.sqlite_stage(self.ctx)
        self.lite, self.torn = {}, {}

    def file(self, was: str, now: Path, text="torn"):
        now.parent.mkdir(parents=True, exist_ok=True)
        now.write_text(text)
        folder = f"{len(self.lite):032x}"
        self.lite[was] = f"/old/ledger/sqlite-copies/{folder}/db"
        (self.stage / folder).mkdir(parents=True, exist_ok=True)
        (self.stage / folder / "db").write_text(f"whole {was}")

    def test_each_in_its_place_and_an_odd_one_is_said(self):
        old, new, out = "/var/lib/docker/7.7/volumes/v/_data", self.t / "new", self.t / "root-ssh"
        self.file(f"{old}/app.db", new / "app.db")
        self.file(f"{old}/a/keys", out / "keys", "mine")
        (new / "a").symlink_to(out)
        self.file(f"{old}/gone/x.db", new / "x")
        self.file("/var/lib/docker/7.7/volumes/v2/_data/app.db", self.t / "else")
        self.file(f"{old}/lost.db", new / "lost.db")
        (self.stage / f"{4:032x}" / "db").unlink()
        hostrestore._databases(self.ctx, old, str(new), self.lite, self.torn)
        self.assertEqual([(new / "app.db").read_text(), (out / "keys").read_text(), (new / "x").read_text(), (new / "lost.db").read_text()],
                         [f"whole {old}/app.db", "mine", "torn", "torn"])
        self.assertEqual(sorted(self.torn), [f"{old}/a/keys", f"{old}/lost.db"])
        self.assertIn("is missing", self.torn[f"{old}/lost.db"])

    def test_in_a_directory_given_to_an_app_too(self):
        media = self.t / "srv/media"
        self.file(f"{media}/app.db", self.t / "unused")
        kept, copies = self.stage.parent, self.t / "copies"
        kept.rename(copies)                                             # the ledger comes back in the same step, after the directory
        put, owned = [], []

        def put_tree(p, env, snap, path, dst, *more):
            put.append(path)
            if path == str(kept):
                copies.rename(kept)
            else:
                Path(dst).mkdir(parents=True, exist_ok=True)
                (Path(dst) / "app.db").write_text("torn")
        self.patch(resticcmd, "put_tree", put_tree)
        self.patch(succession, "own_trees", lambda ctx, pt, trees: owned.append((trees, (media / "app.db").read_text())))
        self.ctx.state.mkdir(exist_ok=True)
        (self.ctx.state / "last_commit").write_text("a" * 40 + "\n")
        (self.ctx.repo / ".git").mkdir(parents=True)
        self.ctx.git_home.mkdir(exist_ok=True)
        (self.ctx.git_home / "last_commit").write_text("b" * 40 + "\n")
        hostrestore._tree(pctl, self.ctx, {}, SNAP, [str(media), "/v/volumes/x/_data", str(kept)], self.t / "own", {}, self.lite, self.torn)
        self.assertEqual([(x.name, x.read_text()) for x in self.ctx.git_home.iterdir()], [("last_commit", "a" * 40 + " adopted\n")],
                         "Git is the old server's from here on: what this one had applied from a repository of its own does not count")
        self.assertFalse(self.ctx.repo.exists())
        self.assertEqual((put, self.torn), ([str(media), str(kept)], {}))
        self.assertEqual(owned, [([str(media), str(kept)], f"whole {media}/app.db")], "with the owner of the file it replaces, before those move")


class Owners(unittest.TestCase):
    @asroot.needed("changes owners")
    def test_the_old_servers_numbers_become_this_ones_and_links_are_not_followed(self):
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            root, out = Path(t) / "r", Path(t) / "out"
            (root / "d").mkdir(parents=True)
            out.write_text("x")
            os.chown(out, 997, 997)
            files = {"d/app": (100_033, 100_000), "d/broker": (997, 990), "d/other": (55, 66)}
            for name, (u, g) in files.items():
                (root / name).write_text("x")
                os.chown(root / name, u, g)
            os.chmod(root / "d" / "app", 0o2750)
            (root / "d" / "link").symlink_to(out)
            os.chown(root / "d" / "link", 997, 990, follow_symlinks=False)
            n = succession.renumber(str(root), {997: 1200}, {990: 1300}, (100_000, 300_000))
            own = {x: (os.lstat(root / x).st_uid, os.lstat(root / x).st_gid) for x in (*files, "d/link")}
            self.assertEqual(own, {"d/app": (300_033, 300_000), "d/broker": (1200, 1300), "d/other": (55, 66), "d/link": (1200, 1300)})
            self.assertEqual((n, os.stat(out).st_uid, os.stat(root / "d" / "app").st_mode & 0o7777), (3, 997, 0o2750))

    def test_whom_an_access_list_names_is_somebody_else_here_too(self):
        import tempfile
        b = brokeraccess
        acl = lambda *who: b.encode([(b.USER_OBJ, 7, b.UNDEFINED), (b.GROUP_OBJ, 5, b.UNDEFINED), (b.MASK, 7, b.UNDEFINED), (b.OTHER, 0, b.UNDEFINED), *who])
        with tempfile.TemporaryDirectory() as t:
            d = Path(t, "r", "d")
            d.mkdir(parents=True)
            for kind in (b.ACCESS, b.DEFAULT):
                os.setxattr(d, kind, acl((b.NAMED_USER, 7, 100_033), (b.NAMED_USER, 4, 55), (b.NAMED_GROUP, 5, 990)))
            n = succession.renumber(f"{t}/r", {997: 1200}, {990: 1300}, (100_000, 300_000))
            want = sorted(b.decode(acl((b.NAMED_USER, 7, 300_033), (b.NAMED_USER, 4, 55), (b.NAMED_GROUP, 5, 1300))))
            self.assertEqual((n, sorted(b.decode(os.getxattr(d, b.ACCESS))), sorted(b.decode(os.getxattr(d, b.DEFAULT)))), (1, want, want))
            self.assertEqual(succession.renumber(f"{t}/r", {997: 1200}, {990: 1300}, (100_000, 300_000)), 0, "a second time there is nothing left to do")

    def test_only_the_platforms_own_users_and_only_when_they_differ(self):
        with mock.patch.object(succession, "ids", lambda: {"paas-broker": 5, "group:paas-broker": 6, "paas-edge": 7}):
            got = succession.numbers({"ids": {"paas-broker": 9, "group:paas-broker": 6, "paas-edge": 7, "paas-gone": 3, "x": "y"}})
        self.assertEqual(got, ({9: 5}, {}))
        self.assertTrue(brokeraccess.USER)

    def test_a_registrys_files_and_nothing_else(self):
        import imagegc
        root = "/var/lib/docker/volumes/paas-registry/_data/docker/registry/v2"
        ok = [f"{root}/blobs/sha256/aa/{'a' * 64}/data", f"{root}/repositories/shop/_manifests/revisions/sha256/{'a' * 64}/link",
              f"{root}/repositories/shop/_layers/sha256/{'a' * 64}/link"]
        bad = ["/etc/cron.d/x", f"{root}/../../../x", f"{root}/blobs/sha256/aa/x", f"{root}x/blobs/sha256/aa/{'a' * 64}/data"]
        self.assertEqual([hostrestore._registry_file(imagegc, x, root) for x in ok + bad], [True] * 3 + [False] * 4)
        self.assertTrue(services.CATALOG)


if __name__ == "__main__":
    unittest.main()
