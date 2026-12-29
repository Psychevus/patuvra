"""`pctl service restore` (pctl/svcrestore.py): a managed service put back from its backup.

Until 0.25 there was no such command: on a new machine a PostgreSQL or Valkey service had to be rebuilt by hand from the
drill's source (DR-03), and a service deleted with its volume kept could not be taken back. Docker, restic and the
engines are stand-ins here; the same calls run against real ones in tests/realistic/service_restore_e2e.py."""
import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import jobs  # noqa: E402
import lostdata  # noqa: E402
import pctl  # noqa: E402
import pitr  # noqa: E402
import resticcmd  # noqa: E402
import services  # noqa: E402
import stale  # noqa: E402
import supabase  # noqa: E402
import supabase_own  # noqa: E402
import svcrestore  # noqa: E402
from svcrec import full  # noqa: E402

VOL = "paas-svc-main-data"


def done(out="", rc=0, err=""):
    return SimpleNamespace(returncode=rc, stdout=out, stderr=err)


REAL_START = services.start


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        conf = self.t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t.name}/state"\nrun_dir = "{t.name}/run"\nrepo_dir = "{t.name}/repo"\n'
                        f'memory_budget = "2g"\ndomain = "x.test"\nbackup_env = "{t.name}/backup.env"\nledger_dir = "{t.name}/ledger"\n'
                        f'age_identity = "{t.name}/keys/host.agekey"\n')
        env = mock.patch.dict(os.environ, {"PAAS_SANDBOXED": ""})
        env.start()
        self.addCleanup(env.stop)
        self.ctx = pctl.Ctx(conf)
        self.events = []
        self.ctx.event = lambda kind, **kv: self.events.append((kind, kv))
        self.volumes, self.networks, self.subnets, self.ran, self.loaded = set(), set(), set(), [], []
        self.checks = [{"database": "shop", "ok": True}, {"check": "roles", "ok": True}]
        self.repo = {"RESTIC_REPOSITORY": "/r"}
        for obj, name, new in (
                (pctl, "run", self.run_), (pctl, "backup_env", lambda ctx: dict(self.repo)), (services, "_open", lambda *a: "pw"),
                (services, "_seal", lambda *a: None), (services, "_exec", lambda *a, **k: ""), (services, "load_pg", self.load_pg),
                (services, "used_subnets", lambda p: set(self.subnets)), (services, "start", self.start),
                (services, "bound_apps", lambda ctx, name, p: ["shop/production"]), (services, "_pipe", self.pipe),
                (jobs, "WITNESS", SimpleNamespace(available=lambda: False)), (svcrestore, "READY_S", 1)):
            m = mock.patch.object(obj, name, new)
            m.start()
            self.addCleanup(m.stop)
        self.service("main", "postgres")

    def service(self, name, kind, **kv):
        self.svc = full({"name": name, "kind": kind, "databases": {"shop": {"role": "shop_production"}}, **kv})
        services.save(pctl, self.ctx, self.svc)
        d = services.secret_dir(self.ctx) / name
        (d / "roles").mkdir(parents=True, exist_ok=True)
        (d / "admin.age").write_text("x")
        (d / "roles" / "shop_production.age").write_text("x")

    def backups(self, *recs, name="main"):
        for r in recs:
            pctl.append_jsonl(services.state_dir(self.ctx) / name / "backups.jsonl",
                              {"ok": True, "seconds": 60, "roles_snapshot": "r" * 64, "items": [{"database": "shop", "snapshot": "a" * 64}], **r})

    def run_(self, cmd, **kw):
        self.ran.append(cmd)
        if cmd[:3] == ["docker", "volume", "inspect"]:
            return done("[]") if cmd[3] in self.volumes else done(rc=1)
        if cmd[:3] == ["docker", "volume", "create"]:
            self.volumes.add(cmd[-1])
        if cmd[:3] == ["docker", "volume", "rm"]:
            self.volumes.discard(cmd[-1])
        if cmd[:3] == ["docker", "network", "inspect"]:
            return done(rc=0 if cmd[3] in self.networks else 1)
        return done("aof_rewrite_in_progress:0\naof_rewrite_scheduled:0\naof_last_bgrewrite_status:ok" if "INFO" in cmd else
                    "7" if "DBSIZE" in cmd else "")

    def pipe(self, src, dst, **kw):
        self.piped = src, dst, kw
        return "d" * 64, 5, b""

    def load_pg(self, p, ctx, svc, man, tag, env, host="/var/run/postgresql"):
        self.loaded.append((man["ts"], env.get("RESTIC_REPOSITORY"), tag, host, svcrestore.unfinished(ctx, svc["name"])))
        if isinstance(self.checks, BaseException):
            raise self.checks
        return list(self.checks)

    def start(self, p, ctx, name, wait=90):
        self.started = name, services.load(ctx, name)
        return services.load(ctx, name)

    def restore(self, name="main", **kw):
        return svcrestore.restore(services, pctl, self.ctx, name, **kw)


class Restore(Base):
    def test_the_last_complete_backup_comes_back_and_the_service_starts(self):
        self.backups({"ts": "2026-12-20T03:15:00Z"}, {"ts": "2026-12-21T03:15:00Z"}, {"ts": "2026-12-22T03:15:00Z", "ok": False})
        res = self.restore()
        self.assertTrue(res["ok"])
        (ts, _, tag, host, note), = self.loaded
        self.assertEqual((ts, tag, host), ("2026-12-21T03:15:00Z", "paas-restore-main", "127.0.0.1"))   # its app's password is asked for
        self.assertEqual(note["backup"], ts)                                    # a cut-off restore is known from here on
        self.assertIsNone(svcrestore.unfinished(self.ctx, "main"))
        self.assertEqual(self.started[0], "main")
        self.assertEqual(self.started[1]["restored"]["backup"], ts)
        engine = next(c for c in self.ran if c[:3] == ["docker", "run", "-d"])
        self.assertEqual(engine[engine.index("--network") + 1], "none")         # no app reaches a half-restored database
        self.assertIn("archive_mode=off", engine)

    def test_it_never_writes_over_data(self):
        self.backups({"ts": "2026-12-21T03:15:00Z"})
        self.volumes.add(VOL)
        with self.assertRaisesRegex(services.ServiceError, "exists, and a restore never writes over data"):
            self.restore()
        self.assertEqual(self.volumes, {VOL})
        self.assertFalse(self.loaded)

    def empty(self, state):
        """The volume is gone; or a start of 0.25 has made an empty one in its place."""
        real, there = self.run_, self.t / "vol"
        there.mkdir(exist_ok=True)

        def run_(cmd, **kw):
            if cmd[:4] == ["docker", "volume", "inspect", "-f"]:
                self.ran.append(cmd)
                return done(str(there)) if state == "empty" else done(rc=1, err=f"Error response from daemon: get {VOL}: no such volume")
            if cmd[:2] == ["docker", "inspect"]:
                self.ran.append(cmd)
                return done("restarting unhealthy 9 x" if "Health" in cmd[3] else "false") if state == "empty" else done(rc=1)
            return real(cmd, **kw)
        return mock.patch.object(pctl, "run", run_)

    def test_a_lost_volume_is_not_replaced_by_an_empty_one(self):
        """Seen on a real engine: Docker made one, the engine went round in circles on it, the doctor said to start the
        service, and the restore refused to write over data."""
        self.service("main", "postgres", version="17.12")
        for state, why in (("gone", "is not there"), ("empty", "is empty")):
            with self.subTest(state), self.empty(state):
                self.ran.clear()
                with self.assertRaisesRegex(services.ServiceError, f"main: its data volume {VOL} {why}.*pctl service restore main"):
                    REAL_START(pctl, self.ctx, "main")
                self.assertFalse([c for c in self.ran if c[:2] in (["docker", "run"], ["docker", "start"])])
                f, = services.health(pctl, self.ctx, "main")["findings"]
                self.assertEqual((f["severity"], f["title"], f["action"]), ("high", f"its data volume {VOL} {why}", "pctl service restore main"))

    def test_while_dockers_data_is_away_nobody_puts_a_backup_in_its_place(self):
        """The disk with Docker's directory was not there at a start (R14-308). The advice was a restore: with it the older data served,
        and what lay unharmed on the disk was in the way when it came back."""
        self.service("main", "postgres", version="17.12")
        self.backups({"ts": "2026-12-21T03:15:00Z"})
        (self.ctx.state / lostdata.STATE).write_text(json.dumps({"id": "two", "away": {"since": "x", "volumes": 1, "disks": ["/mnt/big"], "mounted": False}}))
        away = "nothing of this server's data: /etc/fstab names a disk for /mnt/big, and it is not mounted"
        with self.empty("gone"):
            with self.assertRaisesRegex(services.ServiceError, rf"main: its data volume {VOL} is not there\. .*{away} \(pctl doctor\)$"):
                REAL_START(pctl, self.ctx, "main")
            f, = services.health(pctl, self.ctx, "main")["findings"]
            self.assertEqual((f["title"], f["action"]), (f"its data volume {VOL} is not there", "pctl doctor"))
            self.assertRegex(f["why"], f"until it is there again: .*{away}")
            with self.assertRaisesRegex(services.ServiceError, f"other: .*{away}. No service is made until it is there again"):
                services.create(pctl, self.ctx, "postgres", "other")
            with mock.patch.object(lostdata, "unmounted", lambda home: ["/mnt/big"]), self.assertRaisesRegex(pctl.PctlError, "the data of main would be put on the wrong one"):
                self.restore()
            self.assertEqual((self.volumes, self.loaded), (set(), []))
            with mock.patch.object(lostdata, "unmounted", lambda home: []):         # the owner took its line out of fstab: it is gone for good
                self.assertTrue(self.restore()["ok"])

    def test_an_empty_volume_is_nothing_to_write_over(self):
        self.backups({"ts": "2026-12-21T03:15:00Z"})
        self.volumes.add(VOL)
        with self.empty("empty"):
            self.assertTrue(self.restore()["ok"])
        self.assertTrue(self.loaded)
        (self.t / "vol" / "PG_VERSION").write_text("17")
        with self.empty("empty"), self.assertRaisesRegex(services.ServiceError, "never writes over data"):
            self.restore()

    def test_a_stopped_one_whose_network_went_is_made_anew_on_its_own_data(self):
        """`docker network prune` takes the network of a container that is stopped, and Docker starts it on no other: every start ended with
        "network ... not found", until a person removed the container."""
        self.service("main", "postgres", version="17.12")
        c = self.svc["container"]
        for gone, made in ((False, []), (True, [c])):
            with self.subTest(gone=gone):
                self.ran.clear()

                def run_(cmd, _gone=gone, **kw):
                    if cmd[:2] == ["docker", "inspect"]:
                        self.ran.append(cmd)
                        return done("healthy" if "Health" in cmd[3] else "false")
                    r = self.run_(cmd, **kw)
                    if cmd == ["docker", "start", c] and _gone:
                        raise pctl.PctlError("docker start failed: Error response from daemon: network 2424c159 not found")
                    return r
                self.volumes.add(VOL)
                with mock.patch.object(pctl, "run", run_), mock.patch.object(svcrestore, "lost", lambda *a: ""), \
                        mock.patch.object(services, "single_writer_check", lambda *a: None):
                    REAL_START(pctl, self.ctx, "main")
                self.assertEqual([r[r.index("--name") + 1] for r in self.ran if r[:3] == ["docker", "run", "-d"]], made)
                self.assertEqual([r for r in self.ran if r[:2] == ["docker", "rm"]], [["docker", "rm", c]] if gone else [])
                self.assertEqual(any(r[:3] == ["docker", "network", "create"] for r in self.ran), gone)
                self.assertFalse([r for r in self.ran if r[:3] == ["docker", "volume", "rm"]])

    def test_a_deletion_that_was_cut_off_starts_nothing(self):
        services.save(pctl, self.ctx, {**services.load(self.ctx, "main"), "purging": "2026-12-22T03:00:00Z"})
        with self.assertRaisesRegex(services.ServiceError, "To end it: pctl service delete main --purge --confirm main"):
            REAL_START(pctl, self.ctx, "main")

    def test_a_restore_that_was_cut_off_is_started_again(self):
        self.backups({"ts": "2026-12-21T03:15:00Z"})
        self.checks = KeyboardInterrupt()
        with mock.patch.object(svcrestore, "_remove", lambda *a: None), self.assertRaises(KeyboardInterrupt), \
                mock.patch.object(Path, "unlink", lambda *a, **k: None):         # killed: nothing cleans up
            self.restore()
        self.assertIn(VOL, self.volumes)
        with self.assertRaisesRegex(services.ServiceError, "its restore was cut off"):
            _start(self)
        self.checks = [{"database": "shop", "ok": True}]
        self.assertTrue(self.restore()["ok"])
        self.assertIn(["docker", "volume", "rm", VOL], self.ran)          # the half-filled volume went first

    def test_the_data_is_on_the_disk_before_it_is_called_whole(self):
        self.backups({"ts": "2026-12-21T03:15:00Z"})
        seen = []
        with mock.patch.object(svcrestore.making, "settle", lambda p: seen.append((len(self.loaded), svcrestore.unfinished(self.ctx, "main").get("whole")))):
            self.restore()
        self.assertEqual(seen, [(1, None)])

    def test_killed_after_the_data_was_whole_the_same_command_does_the_rest(self):
        """Found by killing it on a real server: "its volume exists, and a restore never writes over data", and the apps'
        migrations that the restored data did not have still counted as done (NEW-10)."""
        self.service("main", "postgres", pitr={"on": True, "keep_days": 7})
        self.backups({"ts": "2026-12-21T03:15:00Z", "seconds": 60})
        import jobs
        marked, based, dies = [], [], []

        def at(what, does):
            def f(*a, **k):
                if dies == [what]:
                    raise SystemExit("killed")
                return does(*a, **k)
            return f
        for m, n, f in ((jobs, "data_restored", lambda p, ctx, svc, since, who: marked.append(since) or [{"app": "shop"}]),
                        (services, "start", self.start), (pitr, "base_backup", lambda *a: based.append(1) or {"id": "B"})):
            p = mock.patch.object(m, n, at(n, f))
            p.start()
            self.addCleanup(p.stop)
        for where in ("data_restored", "start", "base_backup"):
            with self.subTest(where):
                self.volumes.clear()
                self.loaded.clear()
                marked.clear(), based.clear()
                dies[:] = [where]
                with self.assertRaises(SystemExit):
                    self.restore()
                self.assertIn("did not end", " ".join(self.doctor()))
                with self.assertRaisesRegex(services.ServiceError, "the rest is not done"):
                    self.restore(frm="2026-12-20")
                dies.clear()
                self.ran.clear()
                res = self.restore()
                self.assertEqual((len(self.loaded), res["ok"], res["backup"], res["release_commands"]),
                                 (1, True, "2026-12-21T03:15:00Z", [{"app": "shop"}]))
                self.assertEqual((set(marked), based), ({"2026-12-21T03:14:00Z"}, [1]))
                self.assertEqual([c for c in self.ran if c[:3] == ["docker", "volume", "rm"]], [], "the data was touched")
                self.assertEqual((svcrestore.unfinished(self.ctx, "main"), self.doctor()), (None, []))

    def test_the_rest_of_one_restore_is_not_taken_for_the_next_one(self):
        """Seen on an installed server: a restore was killed at its last step, a night's backup followed, and `--replace` for that
        backup answered "ok" for the one before: nothing had been put back."""
        self.backups({"ts": "2026-12-21T03:15:00Z"})
        with mock.patch.object(services, "start", side_effect=SystemExit("killed")), self.assertRaises(SystemExit):
            self.restore()
        self.backups({"ts": "2026-12-22T03:15:00Z"})
        for kw in ({"replace": True, "confirm": "main"}, {"replace": True, "confirm": "main", "frm": "latest"}, {"frm": "latest"}):
            with self.subTest(kw), self.assertRaisesRegex(services.ServiceError, r"backup of 2026-12-21T03:15:00Z is back and the rest is not done: first pctl "
                                                          r"service restore main\. .*last backup \(2026-12-22T03:15:00Z\): .*--replace --confirm main"):
                self.restore(**kw)
        self.assertEqual((len(self.loaded), len(self.doctor())), (1, 1))
        res = self.restore()                                                       # as the message and the doctor say
        self.assertEqual((res["backup"], len(self.loaded)), ("2026-12-21T03:15:00Z", 1))
        self.assertRegex(res["to_know"][0], "the rest of the restore of .* had been cut off: its data was back already")
        with mock.patch.object(svcrestore.formerdata, "no_room", lambda *a: "it begins"), self.assertRaisesRegex(services.ServiceError, "it begins"):
            self.restore(replace=True, confirm="main")

    def doctor(self) -> list[str]:
        import attention
        return [f["title"] for f in attention.cut_off_services(pctl, self.ctx)]

    def test_a_note_that_cannot_be_read_takes_no_volume_away(self):
        self.backups({"ts": "2026-12-21T03:15:00Z"})
        self.volumes.add(VOL)
        svcrestore.note_path(self.ctx, "main").parent.mkdir(parents=True, exist_ok=True)
        svcrestore.note_path(self.ctx, "main").write_text("{half")
        with self.assertRaisesRegex(services.ServiceError, "cannot be read"):
            self.restore()
        self.assertIn(VOL, self.volumes)
        with self.assertRaisesRegex(services.ServiceError, "its restore was cut off"):
            _start(self)

    def test_a_difference_stops_it_and_removes_what_it_made(self):
        self.backups({"ts": "2026-12-21T03:15:00Z"})
        self.checks = [{"database": "shop", "ok": False, "different_tables": ["public.orders"]}, {"database": "blog", "ok": True}]
        with self.assertRaisesRegex(services.ServiceError, r"shop \(different tables: public.orders\)"):
            self.restore()
        self.assertEqual(self.volumes, set())
        self.assertFalse(hasattr(self, "started"))
        self.assertIn("service.restore_failed", [k for k, _ in self.events])
        res = self.restore(accept_differences=True)
        self.assertFalse(res["ok"])
        self.assertIn("public.orders", services.load(self.ctx, "main")["restored"]["differences"])

    def test_a_section_that_cannot_be_compared_is_said_and_keeps_the_data(self):
        """R14-57: an older release's backup of a sound database was called different, and the restore removed it again."""
        self.backups({"ts": "2026-12-21T03:15:00Z"})
        self.checks = [{"database": "shop", "ok": False, "unproven": True, "not_comparable_sections": ["constraints"], "note": "measured by an older release"}]
        res = self.restore()
        self.assertTrue(res["ok"])
        self.assertIn(VOL, self.volumes)
        self.assertIn("shop: every row is the backup's, but its constraints could not be compared", res["to_know"][0])
        self.assertNotIn("differences", services.load(self.ctx, "main")["restored"])

    def test_an_earlier_backup_by_its_time_or_a_snapshot(self):
        self.backups({"ts": "2026-12-19T03:15:00Z", "items": [{"database": "shop", "snapshot": "c" * 64}]},
                     {"ts": "2026-12-20T03:15:00Z"}, {"ts": "2026-12-21T03:15:00Z"})
        pick = lambda frm: svcrestore.pick(services, self.ctx, "main", frm)["ts"]  # noqa: E731
        self.assertEqual(pick("2026-12-20"), "2026-12-20T03:15:00Z")
        self.assertEqual(pick("cccccccc"), "2026-12-19T03:15:00Z")
        self.assertEqual(pick("latest"), "2026-12-21T03:15:00Z")
        with self.assertRaisesRegex(services.ServiceError, "go back to 2026-12-19"):
            pick("2026-11-01")
        with self.assertRaises(services.ServiceError):
            pick("2026")                                                         # too short to name one backup

    def test_the_repository_of_the_backups_month(self):
        self.repo = {"RESTIC_REPOSITORY": "s3:x/epoch-2027-01", "RESTIC_REPOSITORY_BASE": "s3:x", "RESTIC_EPOCH": "monthly"}
        self.backups({"ts": "2026-12-31T03:15:00Z"})
        self.restore()
        self.assertEqual(self.loaded[0][1], "s3:x/epoch-2026-12")
        self.assertEqual(services.stored_in(pctl, self.ctx, {"ts": "2027-01-01T00:02:00Z", "epoch": "epoch-2026-12"})
                         ["RESTIC_REPOSITORY"], "s3:x/epoch-2026-12")            # it began before midnight

    def test_another_address_when_the_old_one_is_taken(self):
        self.backups({"ts": "2026-12-21T03:15:00Z"})
        self.subnets = {self.svc["subnet"]}
        res = self.restore()
        self.assertEqual(res["address"]["was"], self.svc["ip"])
        self.assertEqual(self.started[1]["ip"], res["address"]["now"])
        self.assertNotEqual(res["address"]["now"], self.svc["ip"])
        self.assertIn("the watchdog starts those that run again within a minute (or now: pctl restart APP ENV): shop/production", res["next"])
        self.assertEqual(stale.asked(self.ctx)["main"]["why"], "the address")

    def test_the_addresses_of_a_stopped_service_are_not_given_away(self):
        """`docker network prune` takes its network while it is stopped: the next new service got its addresses, and it could not be started again."""
        self.service("main", "postgres", stopped=pctl.iso(), subnet="172.30.255.0/24", ip="172.30.255.10", public={"host": "db.x.test", "subnet": "172.30.251.0/24"})
        self.service("second", "postgres", subnet="172.30.253.0/24", ip="172.30.253.10")
        self.subnets = {"172.30.0.0/24", "172.30.254.0/24"}
        self.assertEqual(services.taken_subnets(pctl, self.ctx), {"172.30.0.0/24", "172.30.254.0/24", "172.30.255.0/24", "172.30.251.0/24", "172.30.253.0/24"})
        self.assertEqual(services.taken_subnets(pctl, self.ctx, but="main"), {"172.30.0.0/24", "172.30.254.0/24", "172.30.253.0/24"})
        made = []

        def stop(cmd, **kw):
            if cmd[:3] == ["docker", "network", "create"]:
                made.append(cmd[cmd.index("--subnet") + 1])
                raise RuntimeError("seen enough")
            return self.run_(cmd, **kw)
        with mock.patch.object(pctl, "run", stop), mock.patch.object(pctl, "committed_memory", lambda ctx: 0), self.assertRaisesRegex(RuntimeError, "seen enough"):
            services.create(pctl, self.ctx, "postgres", "third", "96m")
        self.assertEqual(made, ["172.30.252.0/24"])

    def test_one_whose_addresses_somebody_has_is_started_on_others(self):
        """What 0.25 and before left behind: two services with the same addresses, of which one is stopped."""
        self.service("second", "postgres", stopped=pctl.iso())
        self.subnets, was = {self.svc["subnet"]}, self.svc["ip"]
        with contextlib.redirect_stderr(io.StringIO()) as said:
            self.assertTrue(services.ensure_network(pctl, self.ctx, svc := services.load(self.ctx, "second")))
        self.assertEqual((svc["subnet"], svc["ip"]), ("172.30.255.0/24", "172.30.255.10"))
        self.assertEqual(services.load(self.ctx, "second")["ip"], svc["ip"])
        self.assertIn("172.30.255.0/24", self.ran[-1])
        self.assertEqual(self.events, [("service.moved", {"service": "second", "was": was, "now": "172.30.255.10"})])
        self.assertIn("starts those that run again within a minute (or now: pctl restart APP ENV): shop/production", said.getvalue())
        self.assertEqual(set(stale.asked(self.ctx)), {"second"})
        self.networks.add(svc["network"])
        self.assertFalse(services.ensure_network(pctl, self.ctx, svc))

    def test_no_record_of_a_backup_says_where_to_begin(self):
        with self.assertRaisesRegex(services.ServiceError, "pctl recovery restore"):
            self.restore()
        with self.assertRaisesRegex(services.ServiceError, "no service 'other'.*pctl recovery restore"):
            self.restore("other")

    def test_the_old_archive_is_set_aside_and_a_new_base_is_taken(self):
        self.service("main", "postgres", pitr={"on": True, "keep_days": 7})
        self.backups({"ts": "2026-12-21T03:15:00Z"})
        with mock.patch.object(pitr, "base_backup", lambda *a: {"id": "20261222T100000Z"}):
            res = self.restore()
        self.assertEqual(res["archive"]["base"], "20261222T100000Z")
        moves = [c for c in self.ran if "before-restore-" in " ".join(c)]
        self.assertEqual(len(moves), 1)
        self.assertNotIn("rm ", moves[0][-1])                                    # moved, never deleted

    def test_valkey_comes_back_with_its_users_and_an_append_only_file(self):
        self.service("cache", "valkey")
        self.backups({"ts": "2026-12-21T03:15:00Z", "items": [{"database": "dataset", "snapshot": "b" * 64, "keys": 7,
                                                               "sha256": "d" * 64}]}, name="cache")
        res = self.restore("cache")
        self.assertTrue(res["ok"])
        acl = next(c for c in self.ran if c[-1] == "cat > /data/users.acl")
        self.assertIn("--network", acl)
        cmds = [" ".join(c) for c in self.ran]
        on = next(i for i, c in enumerate(cmds) if "CONFIG SET appendonly yes" in c)
        stop = next(i for i, c in enumerate(cmds) if c.startswith("docker stop"))
        self.assertLess(on, stop)                    # an engine that finds no append-only file starts empty

    def test_valkey_with_other_bytes_is_refused(self):
        self.service("cache", "valkey")
        self.backups({"ts": "2026-12-21T03:15:00Z", "items": [{"database": "dataset", "snapshot": "b" * 64, "keys": 7,
                                                               "sha256": "e" * 64}]}, name="cache")
        with self.assertRaisesRegex(services.ServiceError, "bytes are not the ones"):
            self.restore("cache")


_real_start = services.start


def _start(t):
    _real_start(pctl, t.ctx, "main")


class Plane(Base):
    """A Supabase plane's own parts: the functions' code (R14-58). The whole of it runs in tests/realistic/supabase_plane_e2e.py."""

    def setUp(self):
        super().setUp()
        self.code = b"ESZIP the code"
        self.svc = full({"name": "p", "kind": "supabase", "databases": {}, "volume": "paas-svc-p-data", "container": "paas-svc-p",
                         "components": ["auth", "rest", "functions", "gw", "tls"], "edge_functions": {
                             "greet": {"sha256": hashlib.sha256(self.code).hexdigest(), "entrypoint": "file:///w/greet/index.ts"}}})
        self.root, self.put = self.t / "functions", []
        self.root.mkdir()
        for obj, name, new in ((supabase, "drill", lambda *a, **k: {"database": "postgres", "ok": True}), (supabase, "functions_root", lambda p, svc: self.root),
                               (supabase, "set_role_passwords", lambda *a: None), (resticcmd, "put_tree", self.put_tree)):
            m = mock.patch.object(obj, name, new)
            m.start()
            self.addCleanup(m.stop)

    def put_tree(self, p, env, snap, src, dst, *options):
        self.put.append((snap, src))
        (Path(dst) / "greet.eszip").write_bytes(self.code)

    def back(self, item):
        chk, = svcrestore._supabase(services, pctl, self.ctx, self.svc, {"items": [item]}, "tag", {}, "pw")
        return chk

    def test_the_code_of_its_functions_comes_back_with_it(self):
        item = {"functions": {"path": "/v/functions", "snapshot": "f" * 64, "bundles": supabase.bundles_of(self.svc)}}
        self.assertNotIn("functions_missing", self.back(item))
        self.assertEqual(self.put, [("f" * 64, "/v/functions")])
        self.back(item)
        self.assertEqual(len(self.put), 1)                                      # it is there: nothing is written over it

    def test_code_that_the_backup_does_not_have_is_named(self):
        chk = self.back({})
        self.assertEqual((chk["functions_missing"], self.put), (["greet"], []))
        self.assertIn("Deploy them again (pctl service functions)", svcrestore._to_know([chk])[0])
        self.code = b"ESZIP of another day"                                     # an earlier backup: the router would refuse to run it
        self.assertEqual(self.back({"functions": {"path": "/v", "snapshot": "f" * 64, "bundles": {}}})["functions_missing"], ["greet"])

    def test_a_backup_from_before_says_what_is_not_in_it(self):
        self.assertIn("policies on Storage files", svcrestore._to_know([{"database": "postgres", "ok": True, "not_in_backup": supabase_own.NOT_IN_BACKUP}])[0])


class Kept(Base):
    def test_a_deleted_service_comes_back_on_the_volume_it_kept(self):
        d = services.state_dir(self.ctx)
        (d / "main").rename(d / ".retired-main-1766000000")
        self.volumes.add(VOL)
        with self.assertRaisesRegex(services.ServiceError, "--kept"):
            self.restore()
        res = self.restore(kept=True)
        self.assertEqual((res["ok"], self.started[0]), (True, "main"))
        self.assertEqual(self.volumes, {VOL})
        self.assertFalse(self.loaded)

    def test_not_without_its_volume_nor_over_a_live_service(self):
        with self.assertRaisesRegex(services.ServiceError, "exists"):
            self.restore(kept=True)
        d = services.state_dir(self.ctx)
        (d / "main").rename(d / ".retired-main-1766000000")
        with self.assertRaisesRegex(services.ServiceError, "is gone"):
            self.restore(kept=True)
        with self.assertRaisesRegex(services.ServiceError, "was deleted here"):
            self.restore("other", kept=True)


class ReleaseCommands(Base):
    """DR-12: a release command that finished after the moment the data is from is not in the data."""

    def setUp(self):
        super().setUp()
        self.rid = "a" * 64
        self.active = {"release": self.rid}
        self.ctx.env_dir("shop", "production").mkdir(parents=True)
        meta = {"bindings": {"DATABASE_URL": {"service": "main", "database": "shop"}}}
        for name, new in {"all_active": lambda ctx: [("shop", "production")], "stored_spec": lambda *a: {"meta": meta}}.items():
            m = mock.patch.object(pctl, name, new)
            m.start()
            self.addCleanup(m.stop)
        self.ctx.active = lambda app, env: self.active

    def mark(self, phase, when, rid=None, **kv):
        with mock.patch.object(pctl, "iso", lambda *a: when), mock.patch.object(jobs.time, "time_ns", lambda: jobs._ts_ns(when)):
            jobs.step_mark(pctl, self.ctx, "shop", "production", rid or self.rid, phase, **kv)

    def decide(self):
        return jobs.step_decision(pctl, self.ctx, "shop", "production", self.rid, [])

    def test_a_later_command_is_asked_about_and_an_earlier_one_stays_done(self):
        old = "b" * 64
        self.mark("done", "2026-12-20T10:00:00Z", rid=old)
        self.mark("done", "2026-12-21T12:00:00Z")
        self.assertEqual(self.decide()[0], "skip")
        self.backups({"ts": "2026-12-21T03:15:00Z"})
        res = self.restore()
        self.assertEqual([r["release"] for r in res["release_commands"]], [self.rid])
        d, why = self.decide()
        self.assertEqual(d, "hold")
        self.assertIn("2026-12-21T03:14:00Z", why)                               # when the backup began, not when it ended
        self.assertEqual(jobs.step_state(pctl, self.ctx, "shop", "production", old)["phase"], "done")

    def test_a_database_that_is_newer_than_the_command_does_not_have_it(self):
        """An app and its service were removed and set up again: the release had the id that it had, "it finished for this release", and the app went
        live without a table (R14-364)."""
        there = {"main": {"kind": "postgres", "databases": {"shop": {"made": "2026-12-21T11:00:00Z"}, "old": {"created": "2026-12-22T00:00:00Z"}}},
                 "sb": {"kind": "supabase", "created": "2026-12-22T09:00:00Z", "databases": {}}, "cache": {"kind": "valkey", "databases": {}}}
        bound = {"A": {"service": "main", "database": "shop"}, "B": {"service": "main", "database": "old"}, "C": {"service": "cache"}, "D": {"service": "sb"}, "E": {"service": "gone"}}
        with mock.patch.object(services, "load", lambda ctx, name: there.get(name)):
            self.assertEqual(services.databases_since(self.ctx, bound), {"A": "2026-12-21T11:00:00Z", "B": None, "D": "2026-12-22T09:00:00Z"})
        before, after = "2026-12-21T11:59:59Z", "2026-12-21T12:00:01Z"
        for since, said in (({}, "skip"), ({"A": None}, "skip"), ({"A": before}, "skip"), ({"A": after}, "run"), ({"A": after, "D": after}, "run"), ({"A": after, "B": None}, "hold"),
                            ({"A": after, "D": before}, "hold")):
            for phase, unlike in (("done", said), ("resolved-done", said), ("failed", "run"), ("interrupted", "hold")):
                with self.subTest(since=since, phase=phase):
                    jobs.ledger_path(self.ctx, "shop", "production").unlink(missing_ok=True)
                    shutil.rmtree(jobs.mirror_dir(self.ctx), ignore_errors=True)
                    self.mark(phase, "2026-12-21T12:00:00Z")
                    for _ in range(2):
                        jobs.databases_made(pctl, self.ctx, "shop", "production", self.rid, since)
                        d, why = self.decide()
                        self.assertEqual(d, unlike, why)

    def test_a_person_runs_it_again_and_it_is_done_once_more(self):
        self.mark("done", "2026-12-21T12:00:00Z")
        jobs.data_restored(pctl, self.ctx, {"name": "main"}, "2026-12-21T03:15:00Z", "cli", database="shop")
        jobs.resolve_step(pctl, self.ctx, "shop", "production", None, "rerun", "cli")
        self.assertEqual(self.decide()[0], "run")
        jobs.step_mark(pctl, self.ctx, "shop", "production", self.rid, "started", run="r2")
        jobs.step_mark(pctl, self.ctx, "shop", "production", self.rid, "done", run="r2")
        self.assertEqual(self.decide()[0], "skip")

    def test_another_database_marks_nothing(self):
        self.mark("done", "2026-12-21T12:00:00Z")
        self.assertEqual(jobs.data_restored(pctl, self.ctx, {"name": "main"}, "2026-12-21T03:15:00Z", "cli", database="blog"), [])
        self.assertEqual(self.decide()[0], "skip")

    def test_restored_by_hand_a_person_says_so(self):
        self.mark("done", "2026-12-21T12:00:00Z")
        with self.assertRaisesRegex(jobs.JobError, "--after-restore"):
            jobs.resolve_step(pctl, self.ctx, "shop", "production", self.rid, "rerun", "cli")
        jobs.resolve_step(pctl, self.ctx, "shop", "production", self.rid, "rerun", "cli", after_restore=True)
        self.assertEqual(self.decide()[0], "run")

    def test_the_serving_releases_command_runs_at_once(self):
        self.mark("done", "2026-12-21T12:00:00Z")
        jobs.data_restored(pctl, self.ctx, {"name": "main"}, "2026-12-21T03:15:00Z", "cli")
        jobs.resolve_step(pctl, self.ctx, "shop", "production", None, "rerun", "cli")
        spec = {"app": "shop", "env": "production", "release": self.rid}

        def step(p, ctx, spec, rdir, runner=None, on_start=None, on_told=None, on_end=None):
            on_start("r9", "paas-release-shop-production-r9")
            res = {"ok": True, "outcome": "done", "exit": 0, "seconds": 1.0, "output": ""}
            on_end(res)
            return res
        with mock.patch.multiple(pctl, load_release=lambda *a: spec, stage_release=lambda *a: self.t), \
                mock.patch.object(jobs, "run_release_step", step):
            self.assertTrue(jobs.run_on_live(pctl, self.ctx, "shop", "production", self.rid, "cli")["ok"])
            self.assertEqual(self.decide()[0], "skip")
            self.active = {"release": "c" * 64}                                  # not the serving one: its deploy runs it
            self.assertIsNone(jobs.run_on_live(pctl, self.ctx, "shop", "production", self.rid, "cli"))

    def test_the_doctor_names_a_serving_release_whose_migration_is_gone(self):
        import attention
        self.mark("done", "2026-12-21T12:00:00Z")
        jobs.data_restored(pctl, self.ctx, {"name": "main"}, "2026-12-21T03:15:00Z", "cli")
        found = attention.cut_off_release_commands(pctl, self.ctx)
        self.assertEqual([f["severity"] for f in found], ["high"])
        self.assertIn("its data is older than its release command", found[0]["title"])

    # ---- R14-241: the schema that a release needs is not in the data either, and no command of its own need have made it
    def schemas(self, went_live_on: str, there: str) -> None:
        import datastate
        rec = lambda s: {"DATABASE_URL": {"service": "main", "database": "shop", "schema": s, "sections": {"columns": [3, s]}, "ledgers": {}}}  # noqa: E731
        for name, new in (("recorded_for", lambda *a: rec(went_live_on)), ("measure", lambda p, ctx, spec: rec(there) if spec["meta"]["bindings"] else None)):
            m = mock.patch.object(datastate, name, new)
            m.start()
            self.addCleanup(m.stop)

    def test_a_release_whose_app_migrates_at_its_start_is_named(self):
        import attention
        self.schemas("new", "old")
        self.backups({"ts": "2026-12-21T03:15:00Z"})
        said = " ".join(self.restore()["to_know"])
        self.assertIn(f"shop/production runs {self.rid[:12]}, which went live on another schema than the one that is back", said)
        self.assertIn("schema changed (tables and columns)", said)
        self.assertIn("pctl restart shop production", said)
        self.assertNotIn("release-step", said)
        self.assertEqual(services.load(self.ctx, "main")["restored"]["another_schema"], [{"app": "shop", "env": "production", "release": self.rid}])
        f, = attention.older_schema(pctl, self.ctx)
        self.assertEqual((f["severity"], f["subject"], f["title"]), ("high", "shop/production", "shop/production: its database is older than the release that serves"))
        self.assertEqual([a["command"] for a in f["actions"]], ["sudo pctl restart shop production", "pctl rollback shop production --dry-run"])
        with mock.patch.object(pctl, "in_broker", lambda: True):
            self.assertEqual(attention.older_schema(pctl, self.ctx), [], "it cannot look into a database; root's timer tells it (attention.from_root)")
        self.active = {"release": "b" * 64}
        self.assertEqual(attention.older_schema(pctl, self.ctx), [], "another release serves: what it needs is its own deploy's to see")
        self.active = {"release": self.rid}
        self.schemas("new", "new")
        self.assertEqual(attention.older_schema(pctl, self.ctx), [], "the app has migrated")

    def test_one_with_a_command_of_its_own_is_told_that(self):
        import attention
        self.schemas("new", "old")
        self.mark("done", "2026-12-21T12:00:00Z")
        self.backups({"ts": "2026-12-21T03:15:00Z"})
        said = " ".join(self.restore()["to_know"])
        self.assertIn("Its release command makes that again: pctl release-step rerun shop production", said)
        self.assertNotIn("pctl restart", said)
        self.assertEqual(attention.older_schema(pctl, self.ctx), [], "the doctor says it once")
        self.assertEqual(len(attention.cut_off_release_commands(pctl, self.ctx)), 1)

    def test_a_restore_of_the_same_schema_says_nothing(self):
        import attention
        self.schemas("new", "new")
        self.backups({"ts": "2026-12-21T03:15:00Z"})
        self.assertNotIn("to_know", self.restore())
        self.assertNotIn("another_schema", services.load(self.ctx, "main")["restored"])
        self.schemas("new", "old")
        self.assertEqual(attention.older_schema(pctl, self.ctx), [], "a schema that moved without a restore is the deploy's and the rollback's to see")


class IntoTheEngine(unittest.TestCase):
    """What pg_restore is asked, and what the engine is told besides."""
    def test_the_engines_own_database_is_filled_and_every_other_one_made(self):
        asked = []

        def pipe(src, dst, **kw):
            asked.append(dst[dst.index("pg_restore"):])
            return "d", 1, b""
        with mock.patch.object(services, "_pipe", pipe), mock.patch.object(services, "table_counts", lambda *a: {}), \
                mock.patch.object(services, "_app_access", lambda *a: None):
            for db in ("postgres", "shop"):
                r = services._load_pg_db(pctl, None, {"name": "main"}, {"database": db, "snapshot": "s", "sha256": "d", "tables": {}}, "t", {}, "h")
                self.assertTrue(r["ok"], r)
        self.assertEqual([(a[a.index("-d") + 1], "--create" in a) for a in asked], [("postgres", False), ("postgres", True)])

    def test_a_dump_that_only_the_repository_knows_is_read_and_says_so(self):
        """What a release before 0.26 left there after its files were saved (hostrestore._last_dumps). A record that lacks its sum is another
        thing: it is damaged, and proves nothing."""
        it = {"database": "shop", "snapshot": "s", "unrecorded": True}
        with mock.patch.object(services, "_pipe", lambda *a, **k: ("d", 1, b"")), mock.patch.object(services, "table_counts", lambda *a: {"a": 2, "b": 5}), \
                mock.patch.object(services, "_app_access", lambda *a: self.app):
            self.app = None
            self.assertEqual(services._load_pg_db(pctl, None, {"name": "main"}, it, "t", {}, "h"),
                             {"database": "shop", "proof": "read", "tables": 2, "rows_restored": 7, "ok": True})
            self.app = {"ok": False, "why": "password authentication failed"}
            self.assertFalse(services._load_pg_db(pctl, None, {"name": "main"}, it, "t", {}, "h")["ok"])
            with self.assertRaises(KeyError):
                services._load_pg_db(pctl, None, {"name": "main"}, {"database": "shop", "snapshot": "s", "tables": {}}, "t", {}, "h")
        for keys, item, ok in (("7", {"unrecorded": True}, True), ("", {"unrecorded": True}, False), ("900", {"keys": 7}, False), ("7", {"keys": 7}, True)):
            with self.subTest(keys, **item), mock.patch.object(services, "_pipe", lambda *a, **k: ("d", 1, b"")), mock.patch.object(services.time, "sleep"), \
                    mock.patch.object(pctl, "run", lambda cmd, **k: done(keys)):
                got = services.load_valkey(pctl, {"name": "cache", "image": "i"}, {"items": [{"database": "dataset", "snapshot": "s", **item}]}, "v", "t", {})
                self.assertEqual((got["ok"], got["keys_restored"]), (ok, int(keys) if keys else None))

    def test_a_filled_engine_keeps_apps_out_of_its_own_databases(self):
        said = []
        with mock.patch.object(services, "_exec", lambda p, svc, sql, **k: said.append((svc["container"], sql)) or ""), \
                mock.patch.object(services, "_restic", lambda *a, **k: done("")), mock.patch.object(pctl, "run", lambda *a, **k: done("")):
            services.load_pg(pctl, None, {"name": "main"}, {"items": []}, "the-new-engine", {})
        self.assertEqual(said[0][0], "the-new-engine")
        for db in ("postgres", "template1"):
            self.assertIn(f"REVOKE CONNECT ON DATABASE {db} FROM PUBLIC", said[0][1])

if __name__ == "__main__":
    unittest.main()
