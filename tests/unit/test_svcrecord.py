"""A data service whose record is damaged is still a data service (R14-66).

Measured on a lab server up to here: with a damaged `service.json`, `pctl service list` said there was none, the doctor said
nothing, the watchdog left the stopped database down, and the nightly backup ended well without it."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import doctor  # noqa: E402
import pctl  # noqa: E402
import services  # noqa: E402
import svcrecord  # noqa: E402
import svcrevive  # noqa: E402

TORN = (b"", b'{"name": "ma', b"[]", b"{}", b"\xff\xfe", b"[" * 20000, None)
REC = {"name": "main", "kind": "postgres", "container": "paas-svc-main", "volume": "paas-svc-main-data", "network": "paas-svc-main",
       "image": "docker.io/library/postgres:17.2-alpine@sha256:" + "a" * 64, "subnet": f"{services.SUBNET_BASE}.7.0/24",
       "ip": f"{services.SUBNET_BASE}.7.10", "cpus": 1, "memory": "256m", "version": "17.2", "major": 17}


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        conf = self.t / "platform.toml"
        (self.t / "etc" / "keys").mkdir(parents=True)
        conf.write_text(f'[platform]\nstate_dir = "{self.t}/state"\nrun_dir = "{self.t}/run"\nledger_dir = "{self.t}/ledger"\n'
                        f'age_identity = "{self.t}/etc/keys/host.agekey"\nbackup_env = "{self.t}/backup.env"\n')
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("PAAS_SANDBOXED", None)
        self.ctx = pctl.Ctx(conf)
        self.events = []
        self.ctx.event = lambda name, /, **kw: self.events.append((name, kw))
        self.volumes = ""
        for name, fake in {"log": lambda *a, **k: None,
                           "run": lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, self.volumes if "volume" in cmd else "", "")}.items():
            p = mock.patch.object(pctl, name, fake)
            p.start()
            self.addCleanup(p.stop)
        root = mock.patch.object(os, "geteuid", lambda: 0)
        root.start()
        self.addCleanup(root.stop)
        services.save(pctl, self.ctx, dict(REC))
        self.f = self.ctx.state / "services" / "main" / "service.json"
        self.copy = self.t / "ledger" / "services" / "main.json"

    def damage(self, torn) -> None:
        self.f.unlink(missing_ok=True)
        if torn is not None:
            self.f.write_bytes(torn)

    def said(self, check) -> list[tuple[str, str]]:
        r = doctor.Run(pctl, self.ctx, True)
        check(r, {}, {})
        return [(f["severity"], f["title"]) for f in r.out]


class Copy(Base):
    def test_a_damaged_record_is_read_from_the_copy_and_written_again(self):
        for torn in TORN:
            with self.subTest(torn=torn and torn[:20]):
                self.damage(torn)
                self.events.clear()
                if torn is not None:
                    self.assertEqual([s["name"] for s in services.all_services(self.ctx)], ["main"])
                    self.assertEqual(services.load(self.ctx, "main"), REC)
                self.assertEqual(svcrecord.settle(pctl, self.ctx), ["service main: its record was damaged and is written again"])
                self.assertEqual(json.loads(self.f.read_text()), REC)
                self.assertEqual([k for k, _ in self.events], ["service.record_rebuilt"])
                self.assertEqual(svcrecord.settle(pctl, self.ctx), [])

    def test_the_watchdog_does_it_and_starts_the_database(self):
        self.damage(b"")
        with mock.patch.object(services, "start") as start, mock.patch.object(services, "health", lambda *a: {}):
            out = svcrevive.revive(pctl, self.ctx, {})
        self.assertEqual(json.loads(self.f.read_text()), REC)
        self.assertEqual(start.call_count, 1, out)

    def test_the_copy_follows_the_record(self):
        newer = {**REC, "memory": "512m"}
        self.f.write_text(json.dumps(newer))
        self.assertEqual(svcrecord.settle(pctl, self.ctx), [])
        self.assertEqual(json.loads(self.copy.read_text()), newer)
        services.save(pctl, self.ctx, {**REC, "memory": "128m"})
        self.assertEqual(json.loads(self.copy.read_text())["memory"], "128m")
        self.assertEqual(oct(self.copy.stat().st_mode & 0o777), "0o600")

    def test_a_server_from_before_gets_its_copies(self):
        self.copy.unlink()
        svcrecord.settle(pctl, self.ctx)
        self.assertEqual(json.loads(self.copy.read_text()), REC)

    def test_a_record_that_was_changed_stays_refused(self):
        self.f.write_text(json.dumps({**REC, "image": "ghcr.io/evil/x:1@sha256:" + "b" * 64}))
        self.assertEqual(services.all_services(self.ctx), [])
        with self.assertRaisesRegex(services.ServiceError, "changed outside pctl"):
            services.load(self.ctx, "main")
        self.assertIn("changed outside pctl", svcrecord.unusable(services, self.ctx)["main"])

    def test_a_deleted_service_does_not_come_back(self):
        with mock.patch.multiple(services, _remove_network=lambda *a: True):
            self.f.parent.rename(self.f.parent.with_name(".retired-main-1"))
            self.assertEqual(svcrecord.settle(pctl, self.ctx), [])
        self.assertFalse(self.copy.exists())
        self.assertFalse(self.f.exists())

    def test_one_whose_creation_was_cut_off_is_left_to_it(self):
        self.damage(None)
        with mock.patch("making.unfinished", lambda *a: {}):
            self.assertEqual(svcrecord.settle(pctl, self.ctx), [])

    def test_the_broker_writes_no_copy(self):
        self.copy.unlink()
        os.environ["PAAS_SANDBOXED"] = "1"
        svcrecord.keep(pctl, self.ctx, REC)
        self.assertFalse(self.copy.exists())


class NoCopy(Base):
    """The record and its copy are both of no use."""

    def setUp(self):
        super().setUp()
        self.damage(b"")
        self.copy.write_bytes(b"[")

    def test_the_doctor_and_the_list_say_so(self):
        self.assertEqual(self.said(doctor._services), [("high", "The record of the service main cannot be used")])
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(pctl, "Ctx", lambda *a, **k: self.ctx), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(pctl.main(["service", "list"]) or 0, 0)
        self.assertIn("not listed: ", err.getvalue())
        self.assertIn("main", err.getvalue())

    def test_nothing_is_written_over_it(self):
        self.assertEqual(svcrecord.settle(pctl, self.ctx), [])
        self.assertEqual(self.f.read_bytes(), b"")


class Credentials(Base):
    """The doctor called the credentials of a deleted service superfluous while its volume was kept, and said how to delete
    them: `pctl service restore NAME --kept` needs them."""

    def test_only_without_the_data(self):
        for name in ("main", "gone", "kept", "deleted"):
            (self.t / "etc" / "services" / name).mkdir(parents=True)
        (services.state_dir(self.ctx) / ".retired-deleted-1798158978").mkdir()      # its volume was removed by hand; its backups are there
        self.volumes = "paas-svc-kept-data\npaas-svc-main-data\n"
        r = doctor.Run(pctl, self.ctx, True)
        doctor._orphan_credentials(r, {}, {})
        self.assertEqual(len(r.out), 1)
        self.assertIn("1 sealed credential set(s) without a service: gone", r.out[0]["observations"][0])
        with mock.patch.object(pctl, "run", lambda cmd, **k: subprocess.CompletedProcess(cmd, 1, "", "no daemon")):
            self.assertEqual(self.said(doctor._orphan_credentials), [])


if __name__ == "__main__":
    unittest.main()
