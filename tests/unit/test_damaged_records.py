"""One damaged record is that record's trouble (R14-63). Root's record of the backups, torn, ended every later backup in a
traceback after its snapshots were made, for good; `pctl readiness` and `pctl backup status` with it."""
import contextlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import asroot  # noqa: E402
import attention  # noqa: E402
import cli  # noqa: E402
import doctor  # noqa: E402
import backupstate  # noqa: E402
import pctl  # noqa: E402
import safefs  # noqa: E402
import samples  # noqa: E402
import users  # noqa: E402
import vault  # noqa: E402
import weblogin  # noqa: E402
import wgaccess  # noqa: E402

TORN = (b"", b'{"run": {"ts": "2026-12-22T01:00:00Z", "st', b"[]", b"\xff\xfe", b"[" * 20000)


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        conf = self.t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.t}/state"\nrun_dir = "{self.t}/run"\nbackup_env = "{self.t}/backup.env"\n'
                        f'git_dir = "{self.t}/git"\nbuild_dir = "{self.t}/build"\n')
        for d in ("state", "run", "git", "build"):
            (self.t / d).mkdir()
        self.ctx = pctl.Ctx(conf)
        self.events = []
        self.ctx.event = lambda name, **kw: self.events.append((name, kw))
        self.f = backupstate.backup_ledger(self.ctx)
        self.aside = self.f.with_name(self.f.name + ".damaged")
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("PAAS_SANDBOXED", None)

    def said(self) -> list[dict]:
        r = doctor.Run(pctl, self.ctx, True)
        doctor._damaged(r, {}, {})
        return r.out


@asroot.asks
class Records(Base):
    def collect(self) -> int:
        with mock.patch.object(pctl, "status", return_value={"host": {"mem_total": 8 << 30, "mem_available": 4 << 30, "load": (0.1, 0.1, 0.1)},
                                                            "apps": []}):
            return samples.collect(pctl, self.ctx)

    def test_a_damaged_database_is_put_aside_and_a_new_one_begun(self):
        """R14-63: "database disk image is malformed" ended every later run, and `pctl capacity` with it."""
        self.collect()
        path = samples.db_path(self.ctx)
        whole = path.read_bytes()
        aside = path.with_name("metrics.db.damaged")
        for torn in (whole[:len(whole) // 2], b"\x93not a database" * 4000):
            path.write_bytes(torn)
            path.with_name("metrics.db-journal").write_bytes(b"left by the run that was cut off")
            self.assertGreater(self.collect(), 0)
            self.assertEqual(aside.read_bytes(), torn, "kept for whoever wants to look")
            self.assertEqual(self.collect(), self.collect(), "and the next runs write into the new one")
            with contextlib.closing(samples.open_ro(self.ctx)) as con:
                self.assertEqual(con.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        found = self.said()
        self.assertEqual([f["title"] for f in found], ["A record of root's was damaged and put aside: metrics.db"])
        self.assertIn("35 days", " ".join(found[0]["observations"]))

    def test_a_database_that_is_only_busy_is_not_put_aside(self):
        self.collect()
        path = samples.db_path(self.ctx)
        with contextlib.closing(sqlite3.connect(path)) as other:
            other.execute("BEGIN EXCLUSIVE")
            short = sqlite3.connect
            with mock.patch.object(samples.sqlite3, "connect", side_effect=lambda x, **k: short(x, timeout=0.05, **k)), \
                    self.assertRaises(sqlite3.OperationalError):
                self.collect()
        self.assertEqual([f.name for f in path.parent.glob("*.damaged")], [])

    def test_a_profile_that_cannot_be_read_is_measured_again(self):
        f = self.ctx.state / "host-profile.json"
        asked, out = [], io.StringIO()
        prof = {"character": {"memory": {"safe_budget_mb": 100}}}
        with mock.patch.object(pctl, "host_profile", lambda ctx, measure=False: asked.append(measure) or (prof if measure else pctl.read_json(f))), \
                mock.patch.object(pctl, "Ctx", return_value=self.ctx), mock.patch.dict(self.ctx.p, {"memory_budget": "1g"}), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), contextlib.suppress(KeyError):
            f.write_text("")
            cli.main(["host"])
        self.assertEqual(asked, [False, True])

    def test_the_backups_record_starts_anew_and_the_doctor_says_so(self):
        for torn in TORN:
            with self.subTest(torn=torn[:20]):
                self.f.parent.mkdir(exist_ok=True)
                self.f.write_bytes(torn)
                self.events.clear()
                self.assertEqual(pctl.backup_record(self.ctx), {})
                self.assertEqual([(n, kw["record"]) for n, kw in self.events], [("record.damaged", self.f.name)])
                self.assertEqual(self.aside.read_bytes(), torn)                   # for whoever wants to look
                pctl.backup_note(self.ctx, "run", ok=True, status="ok", snapshot="ab" * 32)      # where every night ended
                self.assertEqual(pctl.backup_record(self.ctx)["run"]["status"], "ok")
                self.assertEqual(len(self.events), 1)
                (one,) = self.said()
                self.assertEqual((one["severity"], self.f.name in one["title"], str(self.aside) in json.dumps(one["actions"])), ("medium", True, True))
                self.aside.unlink()
                self.assertEqual(self.said(), [])
                self.f.unlink()
        self.assertEqual(pctl.backup_record(self.ctx), {})                       # none yet is not a damaged one
        self.assertFalse(self.aside.exists())

    def test_bridge_is_told_what_its_broker_may_not_look_for(self):
        """The gate's second round: the broker listed root's own directory, which the kernel refuses it, and said nothing."""
        self.aside.parent.mkdir(parents=True, exist_ok=True)
        self.aside.write_text("{")
        (self.ctx.state / "apps/shop/production").mkdir(parents=True)
        (self.ctx.state / "apps/shop/production/active.json.damaged").write_text("{")
        attention.tell_bridge(pctl, self.ctx)
        listed, glob = [], Path.glob
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}), \
             mock.patch.object(Path, "glob", lambda d, *a, **k: listed.append(str(d)) or glob(d, *a, **k)):
            mine, told = [f["title"] for f in self.said()], [f["title"] for f in attention.from_root(pctl, self.ctx)]
        self.assertNotIn(str(self.f.parent), listed)
        self.assertEqual((mine, told), (["A record of root's was damaged and put aside: active.json"],
                                        [f"A record of root's was damaged and put aside: {self.f.name}"]))

    def test_a_disk_that_does_not_answer_is_not_a_damaged_record(self):
        self.f.parent.mkdir()
        self.f.write_text("{}")
        with mock.patch.object(safefs, "load_json", side_effect=OSError(5, "Input/output error")), self.assertRaises(OSError):
            pctl.backup_record(self.ctx)
        self.assertTrue(self.f.exists())

    def test_a_command_that_needs_the_record_names_it(self):
        f = self.t / "state/services/db/service.json"
        f.parent.mkdir(parents=True)
        f.write_text('{"name": "db", "ki')
        err = io.StringIO()
        with mock.patch.object(pctl, "Ctx", lambda *a: self.ctx), mock.patch.object(pctl, "caller", lambda: ("admin", "t")), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(err):
            self.assertEqual(pctl.main(["service", "show", "db"]), 1)
        said = err.getvalue()
        self.assertNotIn("Traceback", said)
        self.assertIn(f"{f} cannot be read: Unterminated string", said)
        self.assertIn("A record cannot be read", said)


@asroot.asks
class WhatAPersonSetUp(Base):
    """What nothing here can make again: it was read as "never set up", and the next change wrote an empty one over it."""
    TORN = (b"", b'{"users": {"owner": {"id', b"[]", b"7", b"\xff\xfe")
    LEGACY = {"password": {"n": 1}, "totp": {"secret": "ABC"}, "set_up": "2026-01-01T00:00:00Z"}

    def setUp(self):
        super().setUp()
        for mod, name, f in ((users, "STATE", "users/users.json"), (weblogin, "STATE", "weblogin.json"), (wgaccess, "STATE", "wireguard.json"),
                             (vault, "CONF", "vault.json")):
            p = mock.patch.object(mod, name, self.t / "etc" / f)
            p.start()
            self.addCleanup(p.stop)
        (self.t / "etc" / "users").mkdir(parents=True)

    def test_nobody_signs_in_and_nobody_is_forgotten(self):
        with users.edit(legacy=self.LEGACY) as db:
            db["users"]["owner"]["password"] = {"n": 2}                              # changed since
        for torn in self.TORN:
            with self.subTest(torn=torn[:12]):
                users.STATE.write_bytes(torn)
                self.assertEqual(users.load(legacy=self.LEGACY)["users"], {}, "the owner's password of before accounts opens nothing")
                self.assertFalse(users.any_way_in(users.load(legacy=self.LEGACY)))
                with self.assertRaisesRegex(safefs.Damaged, "users.json cannot be read"), users.edit(legacy=self.LEGACY) as db:
                    db["invites"]["x"] = {"exp": 9e12}
                self.assertEqual(users.STATE.read_bytes(), torn)
                (one,) = self.said()
                self.assertEqual((one["severity"], one["title"]), ("high", "Nobody can sign in at the web address: the list of accounts cannot be read"))
        said = io.StringIO()
        with mock.patch.object(pctl, "Ctx", return_value=self.ctx), contextlib.redirect_stderr(said), contextlib.redirect_stdout(said):
            self.assertEqual(cli.main(["users", "list"]), 1)
        self.assertIn("users.json cannot be read", said.getvalue())
        self.assertNotIn("no accounts yet", said.getvalue())
        users.STATE.unlink()
        self.assertEqual(list(users.load(legacy=self.LEGACY)["users"]), ["owner"])

    def test_a_vault_is_not_begun_again_over_the_one_that_was(self):
        st = vault.load_state(self.ctx)
        vault.save_state(self.ctx, st)
        vault.save_conf({**vault.load_conf(), "recipients": [{"key": "age1x"}]})
        self.assertEqual((vault.load_state(self.ctx)["vault"], vault.load_conf()["recipients"]), (st["vault"], [{"key": "age1x"}]))
        for f, load in ((vault.CONF, vault.load_conf), (vault.state_path(self.ctx), lambda: vault.load_state(self.ctx))):
            whole = f.read_bytes()
            for torn in self.TORN:
                with self.subTest(f=f.name, torn=torn[:12]):
                    f.write_bytes(torn)
                    with self.assertRaisesRegex(vault.VaultError, "cannot be read.*Put it back"):
                        load()
                    self.assertEqual([x["severity"] for x in self.said()], ["high"])
            f.write_bytes(whole)
        self.assertEqual(self.said(), [])

    def test_the_settings_of_the_web_sign_in_and_of_the_private_access(self):
        for f, what in ((weblogin.STATE, "web sign-in is off"), (wgaccess.STATE, "Private access")):
            f.write_text("{}")
            self.assertEqual(self.said(), [])
            f.write_text("")
            self.assertIn(what, self.said()[0]["title"])
            f.unlink()


if __name__ == "__main__":
    unittest.main()
