"""Warm standby: the parts that decide what is shipped, who may write, and when a takeover is refused. The whole path
runs between two Docker daemons and a real SSH hop in tests/realistic/standby_e2e.py."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import asroot  # noqa: E402
import brokeraccess  # noqa: E402
import pctl  # noqa: E402
import standalone  # noqa: E402
import sshpair  # noqa: E402
import standby as sb  # noqa: E402


def setUpModule():
    """On an installed server Bridge's broker has a user of its own, and a takeover opens the server's own trees to it: not a test's."""
    m = mock.patch.object(brokeraccess, "gid", lambda: None)
    m.start()
    unittest.addModuleCleanup(m.stop)


KEY = "ssh-ed25519 " + "A" * 68 + " paas-standby"


def heard(inc: Path, age: float, **extra) -> None:
    """A heartbeat the standby has seen land `age` seconds ago, by its own clock (observed.json, as the warm timer
    leaves it): since R11-57 a heartbeat seen for the first time is seen now, whatever its epoch says."""
    import fencing
    now, (boot, bt) = time.time(), fencing.stamp()
    beat = {"epoch": now - age, "primary_time": "x", **extra}
    (inc / "heartbeat").mkdir(parents=True, exist_ok=True)
    (inc / "heartbeat" / "heartbeat.json").write_text(json.dumps(beat))
    (inc.parent / "observed.json").write_text(json.dumps({"epoch": beat["epoch"], "seen": now - age, "boot": boot,
                                                          "boottime": bt - age}))


REACHES = sb._reaches             # the real one: Promote replaces it for every test


class Shipping(unittest.TestCase):
    def test_rsync_line(self):
        s = {"name": "wal/main", "src": "/var/lib/docker/volumes/x/_data", "delete": True, "exclude": ["/keys/standby/"]}
        a = sb.rsync_argv(s, "root@standby.example.org:", ["ssh", "-p", "22"])
        self.assertEqual(a[-2:], ["/var/lib/docker/volumes/x/_data/", "root@standby.example.org:wal/main/"])
        for flag in ("-a", "--numeric-ids", "--partial", "--delay-updates", "--mkpath", "--delete-after",
                     "--exclude=/keys/standby/"):
            self.assertIn(flag, a)
        self.assertEqual(a[a.index("-e") + 1], "ssh -p 22")
        local = sb.rsync_argv({"name": "etc", "src": "/etc/paas/"}, "/tmp/in", None)
        self.assertEqual(local[-2:], ["/etc/paas/", "/tmp/in/etc/"])
        self.assertNotIn("--delete-after", local)
        self.assertEqual(sb._dest({"host": "2001:db8::1"}), "root@[2001:db8::1]:")

    def test_the_record_of_older_releases_ships_alone(self):
        a = sb.rsync_argv({"name": "ledger", "src": "/var/lib/paas-ledger", "include": ["/legacy-releases.json"],
                           "exclude": ["*"]}, "root@standby.example.org:", None)
        self.assertLess(a.index("--include=/legacy-releases.json"), a.index("--exclude=*"))   # first match wins
        self.assertEqual(a[-1], "root@standby.example.org:ledger/")

    def test_late_or_failed_streams_are_findings(self):
        rows = {"wal/main": {"ok": True, "age": 30}, "etc": {"ok": True, "age": 600},
                "heartbeat": {"ok": False, "age": 900, "error": "Connection refused"},
                "volumes/x": {"ok": True, "age": 5000}, "state": {"ok": True, "age": None}}
        f = {x["title"]: x["severity"] for x in sb.ship_findings(rows)}
        self.assertEqual(f, {"The standby is behind on heartbeat": "high", "The standby is behind on volumes/x": "medium",
                             "The standby is behind on state": "medium"})

    def test_a_volume_whose_folder_is_not_found_is_a_copy_that_fails(self):
        """Up to 0.26 it was left out: the standby went without it, and every status said that all was well."""
        import backuprun
        import services
        with tempfile.TemporaryDirectory() as t:
            ctx = types.SimpleNamespace(state=Path(t), conf={}, p={}, event=lambda kind, **kw: events.append((kind, kw)))
            events, ran = [], []

            def run(cmd, **kw):
                if cmd[:3] == ["docker", "volume", "inspect"] and cmd[3] == "files":
                    return subprocess.CompletedProcess(cmd, 0, json.dumps([{"Mountpoint": "/v/files", "Labels": None}]), "")
                if cmd[:3] == ["docker", "volume", "inspect"] and cmd[3] == "wal-main":
                    return subprocess.CompletedProcess(cmd, 0, json.dumps([{"Mountpoint": "/v/w", "Labels": {"paas.stateful": "postgres-wal"}}]), "")
                if cmd[:3] == ["docker", "volume", "inspect"]:
                    if kw.get("check") is False:
                        return subprocess.CompletedProcess(cmd, 1, "", "no such volume")
                    raise pctl.PctlError("Error response from daemon: get orders: no such volume")
                if cmd[0] == "rsync":
                    ran.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, "", "")
            with mock.patch.object(pctl, "run", run), mock.patch.object(backuprun, "volumes", lambda p, c: ["files", "orders", "wal-main"]), \
                    mock.patch.object(services, "all_services", lambda c: []), mock.patch.object(sb, "etc_dir", lambda c: Path("/etc/paas")), \
                    mock.patch.object(sb, "load_conf", lambda c: {"host": "standby.example.org", "local_dir": t + "/in"}), \
                    mock.patch.object(sb, "_public_hosts", lambda p, c: []), mock.patch.object(sb.standbycare, "facts", lambda p, c, v: {"v": 1}):
                got = sb.ship(pctl, ctx, force=True)
                status = sb.primary_status(pctl, ctx)
        self.assertEqual(got["failed"], ["volumes/orders"])
        self.assertIn("volumes/files", got["shipped"])
        self.assertNotIn("volumes/wal-main", got["shipped"] + got["failed"])
        self.assertFalse([c for c in ran if any("orders" in a for a in c)])
        self.assertEqual(events, [("standby.ship_failed", {"streams": ["volumes/orders"]})])
        f = next(x for x in status["findings"] if "volumes/orders" in x["title"])
        self.assertIn("never copied", f["observations"][0])
        self.assertIn("its folder was not found", f["observations"][1])


class Accept(unittest.TestCase):
    def setUp(self):
        if not shutil.which("rrsync"):
            self.skipTest("needs rrsync (rsync 3.2.4+)")
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        self.asked: list[list[str]] = []           # of systemd: this server's own timers are not the test's to start
        run = pctl.run

        def stand_in(cmd, *a, **k):
            if cmd[0] != "systemctl":
                return run(cmd, *a, **k)
            self.asked.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        p = mock.patch.object(pctl, "run", stand_in)
        p.start()
        self.addCleanup(p.stop)

    def test_the_key_may_only_write_into_the_incoming_folder_from_the_primary(self):
        auth = self.t / "authorized_keys"
        auth.write_text("ssh-ed25519 BBBB owner@laptop\nrestrict,command=\"x\" ssh-ed25519 CCCC paas-standby\n")
        r = sb.accept(pctl, KEY, "203.0.113.10", incoming=self.t / "in", authorized=auth)
        self.assertEqual([c for c in self.asked if c[1] == "enable"], [["systemctl", "enable", "--now", u] for u in (sb.standbycare.TIMER, *sb.standbycare.SENTRIES)])
        lines = auth.read_text().splitlines()
        self.assertEqual(lines[0], "ssh-ed25519 BBBB owner@laptop")              # other keys stay
        self.assertEqual(len(lines), 2)                                          # an older pairing is replaced
        self.assertTrue(lines[1].startswith('restrict,from="203.0.113.10",command="'))
        self.assertIn(f' -wo {self.t / "in"}" ssh-ed25519 ', lines[1])
        self.assertEqual(oct(os.stat(self.t / "in").st_mode & 0o777), "0o700")
        self.assertEqual(oct(os.stat(auth).st_mode & 0o777), "0o600")
        self.assertEqual(r["from"], "203.0.113.10")
        for bad_key in ("ssh-rsa AAAA", "ssh-ed25519 short", KEY + '"\ncommand="sh"'):
            with self.assertRaises(sb.StandbyError):
                sb.accept(pctl, bad_key, "203.0.113.10", incoming=self.t / "in", authorized=auth)
        for bad_from in ('198.51.100.4",command="sh', "", "a b"):
            with self.assertRaises(sb.StandbyError):
                sb.accept(pctl, KEY, bad_from, incoming=self.t / "in", authorized=auth)


class Promote(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        self.inc = self.t / "in"
        (self.inc / "heartbeat").mkdir(parents=True)
        (self.inc / "state").mkdir()
        way_out = mock.patch.object(sb, "_reaches", return_value=True)       # no test asks the real internet
        self.reaches = way_out.start()
        self.addCleanup(way_out.stop)

    def beat(self, age):
        heard(self.inc, age)

    def test_refused_while_the_primary_is_heard_from(self):
        self.beat(20)
        plan = sb.plan_promote(None, pctl, None, incoming=self.inc)
        self.assertTrue(any("heard from" in b for b in plan["blockers"]))
        self.assertFalse(sb.plan_promote(None, pctl, None, incoming=self.inc, force=True)["blockers"])
        self.beat(sb.STALE_HEARTBEAT + 5)
        self.assertFalse(sb.plan_promote(None, pctl, None, incoming=self.inc)["blockers"])
        (self.t / "observed.json").unlink()          # a standby that first hears of the primary now: it waits
        self.assertTrue(any("heard from" in b for b in sb.plan_promote(None, pctl, None, incoming=self.inc)["blockers"]))
        self.beat(sb.STALE_HEARTBEAT + 5)
        with self.assertRaisesRegex(sb.StandbyError, "type PROMOTE"):
            sb.promote(None, pctl, None, "promote", incoming=self.inc)
        shutil.rmtree(self.inc / "heartbeat")
        with self.assertRaisesRegex(sb.StandbyError, "nothing has been received"):
            sb.plan_promote(None, pctl, None, incoming=self.inc)

    def test_a_primary_whose_clock_runs_behind_is_still_heard(self):
        """0.19 audit: the 3-minute rule read the primary's own clock; ten minutes slow, it looked long gone. R11-57:
        0.24 still took the FIRST heartbeat at its word, so a primary ten minutes slow was promoted over right after
        its first heartbeat landed (tools/model/fencing_model.py)."""
        (self.inc / "heartbeat" / "heartbeat.json").write_text(json.dumps({"epoch": time.time() - 600, "primary_time": "x"}))
        sb.observe(self.inc)                         # the warm timer: first sight is now, whatever the epoch says
        plan = sb.plan_promote(None, pctl, None, incoming=self.inc, probe=False)
        self.assertTrue(any("heard from" in b for b in plan["blockers"]), plan)
        self.beat(600)                               # seen by this server 600 s ago: silent long enough
        self.assertFalse(sb.plan_promote(None, pctl, None, incoming=self.inc, probe=False)["blockers"])
        (self.inc / "heartbeat" / "heartbeat.json").write_text(json.dumps({"epoch": time.time() - 601, "primary_time": "x"}))
        plan = sb.plan_promote(None, pctl, None, incoming=self.inc, probe=False)    # it shipped again just now
        self.assertTrue(any("heard from" in b for b in plan["blockers"]), plan)

    def test_silence_is_counted_on_this_servers_boot_clock_not_its_wall_clock(self):
        """R11-57 (tools/model/fencing_model.py): the standby counted the primary's silence on its wall clock, so a
        step forward (NTP after drift, a person setting the date) let it promote over a primary that had just
        renewed its lease."""
        hb = self.inc / "heartbeat" / "heartbeat.json"
        hb.write_text(json.dumps({"epoch": 1000.0, "primary_time": "x", "lease_seconds": 300}))
        clock = ["b1", 50.0]
        tick = lambda: (clock[0], clock[1])        # noqa: E731
        sb.observe(self.inc, now=1000.0, clock=tick)
        self.assertLess(sb.heartbeat_age(self.inc, now=1000.0 + 3600, clock=tick), 1)   # the wall clock jumped an hour
        clock[1] += 500
        self.assertEqual(round(sb.heartbeat_age(self.inc, now=1000.0 + 4100, clock=tick)), 500)
        clock[:] = ["b2", 30.0]                      # this server started again: 30 s known, no more
        self.assertEqual(round(sb.heartbeat_age(self.inc, now=1000.0 + 9999, clock=tick)), 30)

    def test_a_primary_that_still_serves_its_names_blocks_promote(self):
        heard(self.inc, 900, hosts=[{"host": "shop.example.com", "path": "/health"}, {"host": "bad host", "path": "/"}])
        asked = []
        plan = sb.plan_promote(None, pctl, None, incoming=self.inc,
                               probe=lambda h, path: asked.append((h, path)) or "f" * 64)
        self.assertEqual(asked, [("shop.example.com", "/health")])     # a malformed name is never dialled
        self.assertTrue(any("still served" in b for b in plan["blockers"]))
        self.assertFalse(sb.plan_promote(None, pctl, None, incoming=self.inc, probe=lambda h, path: None)["blockers"])

    def plan(self, answers, **kw):
        with mock.patch.object(sb, "_probe", lambda host, path: answers.get(host)):
            return sb.plan_promote(None, pctl, None, incoming=self.inc, **kw)

    def test_a_standby_that_is_cut_off_itself_does_not_take_the_silence_for_the_primarys_end(self):
        """No answer from the primary's names and no heartbeat: that is also what a standby sees whose own network is down.
        Up to 0.26 it took over; the primary went on serving, and with no lease nothing stopped it."""
        heard(self.inc, 900, hosts=[{"host": "shop.example.com", "path": "/"}, {"host": "blog.example.com", "path": "/"}])
        plan = self.plan({})                                    # the names are silent, this server reaches the internet
        self.assertEqual(plan["blockers"], [])
        self.assertEqual(plan["outside"], "2 public names of the primary asked: none answered, and this server reaches the internet")
        self.reaches.return_value = False
        plan = self.plan({})
        self.assertEqual(len(plan["blockers"]), 1)
        self.assertRegex(plan["blockers"][0], "nothing outside answers this server.*the primary may be serving")
        forced = self.plan({}, force=True)
        self.assertEqual(forced["blockers"], [])
        self.assertRegex(forced["overridden"][-1], "taken for down on its silence alone")      # on record, never silent
        heard(self.inc, 900, hosts=[{"host": "shop.example.com", "path": "/"}], lease_seconds=600)
        self.assertEqual(self.plan({}, now=time.time() + 900)["blockers"], [])     # its lease ran out: it stopped by itself

    def test_the_plan_says_what_the_internet_said(self):
        heard(self.inc, 900, hosts=[{"host": "shop.example.com", "path": "/"}, {"host": "blog.example.com", "path": "/"}])
        self.reaches.side_effect = AssertionError("a name answered: that this server reaches the internet is known")
        plan = self.plan({"shop.example.com": ""})              # the provider's error page, say
        self.assertEqual((plan["blockers"], plan["served_elsewhere"]), ([], []))
        self.assertEqual(plan["outside"], "2 public names of the primary asked: 1 answered, none of them from this platform")
        plan = self.plan({"shop.example.com": "", "blog.example.com": "f" * 64})
        self.assertEqual(plan["outside"], "2 public names of the primary asked: 2 answered")
        self.assertRegex(plan["blockers"][0], "still served .*blog.example.com answers from release ffffffffffff")
        heard(self.inc, 900)
        self.reaches.side_effect = None
        self.assertRegex(self.plan({})["outside"], "sent no public name to ask: only its silence says")

    def test_an_answer_without_our_header_is_an_answer(self):
        import http.client
        reply = mock.Mock(getheader=lambda name: None)
        with mock.patch.object(http.client, "HTTPSConnection", return_value=mock.Mock(getresponse=lambda: reply)):
            self.assertEqual(sb._probe("shop.example.com", "/"), "")
        with mock.patch.object(http.client, "HTTPSConnection", side_effect=OSError("no route")):
            self.assertIsNone(sb._probe("shop.example.com", "/"))

    def test_the_way_out_is_asked_twice_and_over_both_families(self):
        import netintel
        asked = []

        def https(fam, timeout=4.0):
            asked.append(fam)
            return {"ok": len(asked) == 4}
        with mock.patch.object(netintel, "_https", https):
            self.assertTrue(REACHES())
        self.assertEqual(asked, ["4", "6", "4", "6"])
        with mock.patch.object(netintel, "_https", lambda fam, timeout=4.0: {"ok": False}):
            self.assertFalse(REACHES())

    def test_promote_revokes_the_primarys_key_first(self):
        ak = self.t / "authorized_keys"
        ak.write_text("ssh-ed25519 AAAA mine\nrestrict,command=\"rrsync -wo /x\" ssh-ed25519 BBBB paas-standby\n")
        self.assertTrue(sb.revoke_primary(pctl, ak))
        self.assertEqual(ak.read_text(), "ssh-ed25519 AAAA mine\n")
        self.assertFalse(sb.revoke_primary(pctl, ak))

    def test_the_old_primary_is_told_when_its_key_is_refused(self):
        f = sb.ship_findings({"heartbeat": {"ok": False, "age": 400, "error": "root@sb: Permission denied (publickey)."}})
        self.assertEqual(f[0]["severity"], "critical")
        self.assertIn("fence", f[0]["action"])

    def test_a_server_whose_address_changed_is_not_told_to_stop(self):
        """Seen on an installed pair: the primary had another address after a move, its standby refused it, and the doctor said that the
        standby may have taken over and that this server's apps had to be stopped. They were the only ones that served."""
        err = "root@sb: Permission denied (publickey).\r\nrsync: connection unexpectedly closed (0 bytes received so far) [sender]\nrsync error: unexplained error (code 255)"
        row = {"ok": False, "age": 90, "error": err, "from": "203.0.113.7", "here": "203.0.113.8"}
        f = sb.ship_findings({"heartbeat": row}, None, "ssh-ed25519 AAAA paas-standby")
        self.assertEqual((f[0]["title"], f[0]["severity"]), ("The standby refuses this server: its address has changed", "high"))
        self.assertIn("accept --primary-key 'ssh-ed25519 AAAA paas-standby' --from 203.0.113.8", f[0]["action"])
        self.assertNotIn("stop", f[0]["action"] + f[0]["why"])
        self.assertEqual(f[0]["observations"][0], "heartbeat: root@sb: Permission denied (publickey).")
        for same in ({**row, "here": "203.0.113.7"}, {**row, "from": None}, {**row, "here": None}):
            self.assertIn("may have taken over", sb.ship_findings({"heartbeat": same})[0]["title"])
        self.assertEqual(sb.ship_findings({"heartbeat": {**row, "took_over": True}})[0]["severity"], "critical")      # it said so itself

    def test_a_standby_that_is_away_is_not_asked_to_copy_more(self):
        for err, want in (("ssh: connect to host 203.0.113.9 port 22: No route to host", "standby pair ADDRESS"), ("no answer within 120 s", "standby pair ADDRESS"),
                          ("rsync: write failed on \"/x\": No space left on device (28)", "ship --force")):
            f = sb.ship_findings({"wal/main": {"ok": False, "age": 400, "error": err}})[0]
            self.assertIn(want, f["action"])
            self.assertEqual(f["observations"][1], err)

    def test_the_address_the_standby_sees(self):
        with mock.patch.object(sshpair, "address_towards", lambda conf: "10.0.0.5"):
            self.assertEqual(sshpair.seen_as({"host": "10.0.0.9"}), "10.0.0.5")
            self.assertIsNone(sshpair.seen_as({"host": "8.8." + "8.8"}))                      # translated on the way: a person knows the outer one
        self.assertEqual(sshpair.address_towards({"host": "127.0.0.1", "port": 22}), "127.0.0.1")
        self.assertIsNone(sshpair.address_towards({"local_dir": "/x"}))

    def test_links_are_put_back_as_the_primary_had_them(self):
        d = self.t / "vol"
        (d / "a").mkdir(parents=True)
        os.symlink("/rsyncd-munged/../img/logo.svg", d / "a" / "cur")
        os.symlink("plain", d / "keep")
        self.assertEqual(sb.unmunge_links(str(d)), 1)
        self.assertEqual(os.readlink(d / "a" / "cur"), "../img/logo.svg")
        self.assertEqual(os.readlink(d / "keep"), "plain")


class FakeP:
    """pctl as promote uses it, with docker, rsync and systemctl recorded instead of run."""
    def __init__(self, fail_on=None):
        self.calls, self.fail_on, self.containers, self.volumes = [], fail_on, set(), {}
        self.write_atomic, self.read_json, self.iso, self.redact = pctl.write_atomic, pctl.read_json, pctl.iso, pctl.redact
        self.read_text, self.flocked = pctl.read_text, pctl.flocked

    PctlError = pctl.PctlError

    @staticmethod
    def in_broker():
        return False

    @staticmethod
    def all_active(ctx):
        return []

    def run(self, argv, check=True, timeout=None):
        self.calls.append(argv)
        if self.fail_on and self.fail_on(argv):
            self.fail_on = None
            raise pctl.PctlError("rsync: connection unexpectedly closed")
        rc, out = 0, ""
        if argv[:2] == ["docker", "rm"]:
            self.containers.discard(argv[-1])
        if argv[:2] == ["docker", "inspect"]:
            rc = 0 if argv[-1] in self.containers else 1
            out = "true" if rc == 0 and "-f" in argv else ""
        if argv[:3] == ["docker", "volume", "inspect"]:
            mp = self.volumes.get(argv[-1])
            rc, out = (0, json.dumps([{"Name": argv[-1], "Mountpoint": mp}])) if mp else (1, "")
        if argv[:3] == ["docker", "ps", "-a"]:
            vol = next((a.split("=", 1)[1] for a in argv if a.startswith("volume=")), "")
            out = "\n".join(self.volume_users.get(vol, []))
        if argv[:3] == ["docker", "run", "-d"] and not self.start_fails:
            self.containers.add(argv[argv.index("--name") + 1])
        return type("R", (), {"returncode": rc, "stdout": out, "stderr": ""})()

    volume_users: dict = {}
    start_fails = False

    @staticmethod
    def parse_size(v):
        return pctl.parse_size(v)


class FakeSvc:
    def __init__(self, p, names):
        self.p, self.recovering = p, {n: True for n in names}
        p.containers |= {sb.warm_name(n) for n in names}

    def _exec(self, p, eng, sql, timeout=None):
        name = eng["container"][len("paas-standby-"):]
        if eng["container"] not in p.containers:
            raise pctl.PctlError("no such container")
        if "pg_promote" in sql:
            self.recovering[name] = False
            return "t"
        return ("t" if self.recovering[name] else "f") + "\t2026-12-12T20:00:00Z"

    def all_services(self, ctx):
        return []

    @staticmethod
    def pg_settings(mb, planner=None):
        return {"shared_buffers": f"{mb // 4}MB"}

    @staticmethod
    def mb(p, v):
        return pctl.parse_size(v) // 2**20


class Ctx:
    remap = 0                                   # Docker's userns-remap base (0: none)

    def __init__(self, state):
        self.state, self.events = state, []
        self.run = Path(f"{state}-run")
        self.repo = Path(f"{state}-git/repo")
        self.p = {"age_identity": str(state.parent / "own-etc" / "keys" / "host.agekey")}      # not the etc a test promotes into

    def host_uid(self, uid):
        return uid + self.remap

    def remap_base(self):
        return self.remap or None

    def event(self, kind, **kw):
        self.events.append((kind, kw))


class WarmUnderRemap(unittest.TestCase):
    """0.24 (R11-30): the installer runs Docker with userns-remap, so the recovering engine's postgres (uid 70 in the
    image) is uid base+70 on the host. warm gave the archive and data volumes, and every WAL file it copied, host
    uid 70: the engine could not remove the base it had unpacked (measured with tests/realistic/standby_e2e.py on
    two remapped daemons: "rm: can't remove '/archive/.base-...tar.gz': Permission denied"), so a standby on a real
    installation never became warm, and promote refused for want of a recovering engine."""

    def test_the_engines_files_belong_to_postgres_as_the_remapped_namespace_has_it(self):
        t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, t, True)
        inc = t / "in"
        (inc / "heartbeat").mkdir(parents=True)
        (inc / "heartbeat" / "heartbeat.json").write_text(json.dumps({"epoch": time.time() - 30, "primary_time": "x"}))
        d = inc / "state" / "services" / "main"
        d.mkdir(parents=True)
        (d / "service.json").write_text(json.dumps({"name": "main", "kind": "postgres", "pitr": {"on": True},
                                                    "memory": "256m", "image": "postgres@sha256:" + "1" * 64}))
        base = inc / "wal" / "main" / "base" / "20261216T040000Z"
        base.mkdir(parents=True)
        (base / "backup.json").write_text(json.dumps({"started": "2026-12-16T04:00:00Z"}))
        (base / "base.tar.gz").write_bytes(b"tar")
        (inc / "wal" / "main" / "archive").mkdir()
        for n in ("000000010000000000000001", "000000010000000000000002"):
            (inc / "wal" / "main" / "archive" / n).write_text(n)

        class P(FakeP):
            def run(self, argv, check=True, timeout=None):
                if argv[:3] == ["docker", "volume", "create"]:
                    self.calls.append(argv)
                    v = t / "volumes" / argv[-1]
                    v.mkdir(parents=True, exist_ok=True)
                    self.volumes[argv[-1]] = str(v)
                    return type("R", (), {"returncode": 0, "stdout": argv[-1], "stderr": ""})()
                return super().run(argv, check, timeout)
        fp = P()
        svc = FakeSvc(fp, ["main"])
        ctx = Ctx(t / "state")
        ctx.remap = 100000
        chowns = []
        unpacked = []
        with mock.patch.object(os, "chown", lambda path, u, g: chowns.append((os.path.basename(str(path)), u, g))), \
                mock.patch.object(os, "fchown", lambda fd, u, g: chowns.append((os.path.basename(os.readlink(f"/proc/self/fd/{fd}")), u, g))), \
                mock.patch.object(sb, "_piped", lambda argv, src, t: unpacked.append((src.name, argv[-1])) or (0, "")):
            out = sb.warm(svc, fp, ctx, incoming=inc)
        self.assertEqual(out["main"]["state"], "replaying", out)
        self.assertGreaterEqual(len(chowns), 4, chowns)          # the archive, the data volume, two WAL files
        self.assertEqual({(u, g) for _, u, g in chowns}, {(100070, 100070)}, chowns)
        self.assertEqual(unpacked, [("base.tar.gz", "/var/lib/postgresql/data")])


class ResumablePromote(unittest.TestCase):
    """0.20 (R7-7): a promotion that stopped half way could not be finished: run again, it asked for the recovering
    engines it had removed, bumped the generation a second time and kept the shipped /etc/paas as this server's own."""

    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        self.inc = self.t / "in"
        heard(self.inc, 900)
        for name in ("main", "shop"):
            d = self.inc / "state" / "services" / name
            d.mkdir(parents=True)
            (d / "service.json").write_text(json.dumps({"name": name, "kind": "postgres", "pitr": {"on": True},
                                                        "memory": "256m", "image": "postgres@sha256:" + "1" * 64}))
        (self.inc / "etc").mkdir()
        self.ak = self.t / "authorized_keys"
        self.ak.write_text("ssh-ed25519 AAAA mine\nrestrict ssh-ed25519 BBBB paas-standby\n")
        self.ctx = Ctx(self.t / "state")

    def go(self, p, svc, start_override=False, **kw):
        return sb.promote(svc, p, self.ctx, "PROMOTE", incoming=self.inc, etc=self.t / "etc", start=start_override,
                          probe=False, authorized=self.ak, **kw)

    def test_an_interrupted_promotion_resumes_where_it_stopped(self):
        p = FakeP(fail_on=lambda a: a[0] == "rsync" and str(self.inc / "state") in " ".join(a))
        svc = FakeSvc(p, ["main", "shop"])
        with self.assertRaisesRegex(sb.StandbyError, "stopped at state.*again to resume"):
            self.go(p, svc)
        j = sb.promotion(self.inc)
        self.assertEqual(j["status"], "running")
        self.assertEqual(j["failed"]["step"], "state")
        self.assertIn("db:main", j["done"])
        self.assertEqual(j["generation"], 1)
        keep = j["keep"]
        self.assertEqual(sb.warm(svc, p, self.ctx, incoming=self.inc)["_promotion"]["state"], "refused")
        p.calls.clear()
        r = self.go(p, svc)                                   # the engines are gone: resumed, not refused
        self.assertTrue(r["resumed"])
        self.assertEqual(r["generation"], 1)
        self.assertEqual(json.loads((self.t / "promoted.json").read_text())["generation"], 1)
        self.assertFalse([c for c in p.calls if "pg_promote" in " ".join(c)])
        self.assertFalse([c for c in p.calls if c[0] == "rsync" and f"{self.t / 'etc'}/" == c[-2]])   # own copy kept once
        self.assertEqual(sb.promotion(self.inc)["keep"], keep)
        self.assertEqual(sb.promotion(self.inc)["status"], "data-promoted")     # start=False: nothing was booted (R8-8)
        p.boot = lambda ctx: {"started": ["shop/production"], "failed": [], "recovered": []}
        r = self.go(p, svc, start_override=True)
        self.assertEqual((r["promoted"], sb.promotion(self.inc)["status"]), ("complete", "done"))
        self.assertEqual(json.loads((self.ctx.state / "jobs/tick.json").read_text())["host"], "a copy",
                         "which scheduled slots the primary ran since its last copy is not known: none is caught up")
        with self.assertRaisesRegex(sb.StandbyError, "was promoted at"):
            self.go(p, svc)

    def test_git_is_the_primarys_from_here_on(self):
        """The standby had been set up before it was paired: it has a state repository and a commit of its own, and a pass of
        its own timer may come between two tries."""
        home, theirs, own = self.t / "state-git", "a" * 40, "b" * 40
        (self.inc / "git").mkdir()
        (self.inc / "state/last_commit").write_text(theirs + "\n")
        (home / "repo/.git").mkdir(parents=True)
        (home / "last_commit").write_text(own + "\n")
        (home / "refused-commit.json").write_text("{}")
        p = FakeP(fail_on=lambda a: a[0] == "rsync" and str(self.inc / "git") in " ".join(a))
        mine = mock.patch.object(standalone, "STATE_REPO", self.t / "srv/state.git")
        (self.t / "srv/state.git").mkdir(parents=True)
        mine.start()
        self.addCleanup(mine.stop)
        with mock.patch.object(standalone, "broker_entries", lambda ctx: None):
            with self.assertRaisesRegex(sb.StandbyError, "stopped at git"):
                self.go(p, FakeSvc(p, ["main", "shop"]))
            keep = sb.promotion(self.inc)["keep"]
            self.assertIn(["rsync", "-a", "--numeric-ids", f"{standalone.STATE_REPO}/", f"{keep}/state.git/"], p.calls)
            self.ctx.state.mkdir(exist_ok=True)
            (self.ctx.state / "last_commit").write_text(own + "\n")
            self.go(p, FakeSvc(p, ["main", "shop"]))
        self.assertEqual((home / "last_commit").read_text(), theirs + " adopted\n")
        self.assertEqual([x.name for x in home.iterdir()], ["last_commit"])

    def test_the_primarys_record_of_older_releases_is_taken_over(self):
        (self.inc / "ledger").mkdir()
        rec = {"sealed_at": "2026-12-16T00:00:00Z", "releases": {"shop/production/" + "a" * 64: {"spec": "b" * 64, "secrets": None}}}
        (self.inc / "ledger" / sb.LEGACY).write_text(json.dumps(rec))
        p = FakeP()
        p.boot = lambda ctx: {"started": [], "failed": [], "recovered": []}
        self.go(p, FakeSvc(p, ["main", "shop"]))
        got = self.t / "state-ledger" / sb.LEGACY
        self.assertEqual(json.loads(got.read_text())["releases"], rec["releases"])
        self.assertEqual(oct(got.stat().st_mode & 0o777), "0o600")

    def test_a_database_counts_as_promoted_only_when_it_says_so(self):
        p = FakeP()
        svc = FakeSvc(p, ["main", "shop"])
        svc._exec_real = svc._exec

        def stuck(p_, eng, sql, timeout=None):                # pg_promote returns, the engine stays in recovery
            if "pg_promote" in sql:
                return "f"
            return svc._exec_real(p_, eng, sql, timeout)
        svc._exec = stuck
        with self.assertRaisesRegex(sb.StandbyError, "stopped at db:main.*still says it is in recovery"):
            self.go(p, svc)
        self.assertIn(sb.warm_name("main"), p.containers)     # never removed while unconfirmed
        self.assertNotIn("db:main", sb.promotion(self.inc)["done"])

    @asroot.needed("gives files to the account of the database")
    def test_wal_that_arrived_after_warms_last_run_is_replayed_before_the_promotion(self):
        """0.24 (R11-28): the engine restores only what its archive volume holds; warm copies there once a minute.
        0.23 promoted without the segments that had arrived since, though they were here."""
        arch = self.t / "arch-main"
        arch.mkdir()
        (arch / "000000010000000000000008").write_text("8")
        wal = self.inc / "wal" / "main" / "archive"
        wal.mkdir(parents=True)
        for n in ("000000010000000000000008", "000000010000000000000009", "00000001000000000000000A"):
            (wal / n).write_text(n)
        (wal / ".00000001000000000000000B.Xa9z").write_text("partial")      # rsync's file while it copies
        p = FakeP()
        p.volumes = {"paas-standby-main-archive": str(arch)}
        svc = FakeSvc(p, ["main", "shop"])
        seen, real = {}, svc._exec

        def watch(p_, eng, sql, timeout=None):
            if "pg_promote" in sql:
                seen[eng["container"]] = sorted(os.listdir(arch))
            return real(p_, eng, sql, timeout)
        svc._exec = watch
        with mock.patch.object(os, "chown"):
            self.go(p, svc)
        self.assertEqual(seen[sb.warm_name("main")], ["000000010000000000000008", "000000010000000000000009",
                                                     "00000001000000000000000A"])
        self.assertEqual(sb.promotion(self.inc)["wal_caught_up"], {"main": 2, "shop": 0})

    def test_an_engine_that_vanished_before_confirmation_is_not_taken_as_promoted(self):
        p = FakeP()
        svc = FakeSvc(p, ["main", "shop"])
        j = {"status": "running", "generation": 3, "started": "x", "services": ["main", "shop"], "done": ["revoke"],
             "keep": None}
        sb.journal_path(self.inc).write_text(json.dumps(j))
        p.containers.discard(sb.warm_name("main"))
        p.start_fails = True                                  # it cannot be brought back either
        with mock.patch.object(sb, "ENGINE_WAIT", 0):
            with self.assertRaisesRegex(sb.StandbyError, "never confirmed.*run promote again"):
                self.go(p, svc)
        self.assertNotIn("db:main", sb.promotion(self.inc)["done"])

    # ---- 0.21 (Review #8)
    def test_a_vanished_engine_is_started_again_by_promote_not_by_warm(self):
        """R8-7: 0.20 told the operator to run `pctl standby warm`, which refuses once a promotion exists."""
        p = FakeP()
        svc = FakeSvc(p, ["main", "shop"])
        sb.journal_path(self.inc).write_text(json.dumps({"status": "running", "generation": 1, "started": "x",
                                                          "services": ["main", "shop"], "done": ["revoke"], "keep": None}))
        p.containers.discard(sb.warm_name("main"))
        self.assertEqual(sb.warm(svc, p, self.ctx, incoming=self.inc)["_promotion"]["state"], "refused")
        r = self.go(p, svc)
        self.assertIn("db:main", r["done"])
        started = [c for c in p.calls if c[:3] == ["docker", "run", "-d"] and sb.warm_name("main") in c]
        self.assertEqual(len(started), 1)
        checked = [c for c in p.calls if c[:3] == ["docker", "ps", "-a"] and "volume=paas-svc-main-data" in c]
        self.assertTrue(checked)                              # exclusivity was checked before it started (R8-9)

    def test_no_second_engine_on_a_data_volume(self):
        """R8-9: before any engine starts on a standby, nothing else may mount its data volume."""
        p = FakeP()
        p.volume_users = {"paas-svc-main-data": ["paas-svc-main"]}          # e.g. the service started by hand
        svc = FakeSvc(p, ["main"])
        with self.assertRaisesRegex(sb.StandbyError, "mounted by paas-svc-main"):
            sb.start_recovering_engine(svc, p, {"name": "main", "memory": "256m", "image": "postgres@sha256:" + "1" * 64})
        self.assertFalse([c for c in p.calls if c[:3] == ["docker", "run", "-d"]])

    def test_a_promotion_with_failing_apps_is_not_complete(self):
        """R8-8: 0.20 returned promoted: True and wrote done while every app failed to boot."""
        p = FakeP()
        svc = FakeSvc(p, ["main", "shop"])
        p.boot = lambda ctx: {"started": [], "failed": ["shop/production: image missing"], "recovered": []}
        r = self.go(p, svc, start_override=True)
        self.assertEqual((r["promoted"], r["complete"]), ("data", False))
        self.assertEqual(r["ready"]["data"], True)
        self.assertFalse(r["ready"]["applications"])
        self.assertTrue(r["ready"]["external"].startswith("unverified"))
        self.assertEqual(sb.promotion(self.inc)["status"], "data-promoted")
        self.assertIn("standby.promotion_incomplete", [k for k, _ in self.ctx.events])
        p.boot = lambda ctx: {"started": ["shop/production"], "failed": [], "recovered": []}
        r = self.go(p, svc, start_override=True)                         # resumes at the boot, moves no data again
        self.assertEqual(r["promoted"], "complete")
        self.assertTrue(r["resumed"])

    def test_a_fence_command_runs_before_anything_moves_and_a_failure_stops_it(self):
        """R8-10: with a fence command stored, promote stops the old primary through it first."""
        etc = self.t / "etc"
        etc.mkdir(exist_ok=True)
        flag = self.t / "fenced"
        script = self.t / "fence.sh"
        script.write_text(f"#!/bin/sh\ntest -e {self.t}/allow || exit 7\ntouch {flag}\n")
        script.chmod(0o755)
        (etc / "standby-fence.json").write_text(json.dumps({"command": [str(script)], "check": ["/usr/bin/test", "-e", str(flag)]}))
        p = FakeP()
        svc = FakeSvc(p, ["main", "shop"])
        with self.assertRaisesRegex(sb.StandbyError, "exited 7.*nothing was moved"):
            self.go(p, svc)
        self.assertIsNone(sb.promotion(self.inc), "nothing was moved, not even the key revoked: this server follows as before")
        self.assertIn("paas-standby", self.ak.read_text())
        (self.t / "allow").write_text("")
        r = self.go(p, svc)
        self.assertTrue(flag.exists())
        self.assertEqual(r["done"][0], "fence")
        self.assertEqual((r["fencing"], r["fence"]["outcome"]), ("stonith", "confirmed"))
        self.assertIsNone(r["override"])

    def fence_script(self, code=0, check_code=None):
        etc = self.t / "etc"
        etc.mkdir(exist_ok=True)
        script = self.t / "fence.sh"
        script.write_text(f"#!/bin/sh\nexit {code}\n")
        script.chmod(0o755)
        rec = {"command": [str(script)]}
        if check_code is not None:
            chk = self.t / "check.sh"
            chk.write_text(f"#!/bin/sh\nexit {check_code}\n")
            chk.chmod(0o755)
            rec["check"] = [str(chk)]
        (etc / "standby-fence.json").write_text(json.dumps(rec))

    def test_a_fence_confirmed_by_its_check_is_stonith(self):
        self.fence_script(0, 0)
        p = FakeP()
        r = self.go(p, FakeSvc(p, ["main", "shop"]))
        self.assertEqual((r["fencing"], r["fence"]["outcome"]), ("stonith", "confirmed"))

    def test_forcing_past_a_failed_fence_is_reported_as_such(self):
        """0.23 recorded "fence" as done and reported fencing "stonith" for a promotion forced past a fence command
        that had failed: the journal said the old primary was fenced when nothing had stopped it."""
        self.fence_script(5)
        p = FakeP()
        r = self.go(p, FakeSvc(p, ["main", "shop"]), force=True)
        self.assertEqual(r["fencing"], "stonith-failed")
        self.assertEqual(r["fence"]["outcome"], "failed")
        self.assertTrue(any("forced past it" in x for x in r["override"]["risks"]))
        ev = [kv for k, kv in self.ctx.events if k == "standby.unsafe_override"]
        self.assertEqual(len(ev), 1)
        self.assertEqual(sb.promotion(self.inc)["override"]["reported"], True)

    def test_forcing_before_the_lease_ran_out_is_an_override(self):
        (self.inc / "heartbeat" / "heartbeat.json").write_text(json.dumps(
            {"epoch": time.time() - 30, "primary_time": "x", "lease_seconds": 600}))
        p = FakeP()
        r = self.go(p, FakeSvc(p, ["main", "shop"]), force=True)
        self.assertEqual(r["fencing"], "lease")
        self.assertTrue(any("lease no longer proves" in x for x in r["override"]["risks"]))
        self.assertIn("standby.unsafe_override", [k for k, _ in self.ctx.events])

    def test_an_unreadable_journal_stops_everything(self):
        sb.journal_path(self.inc).write_text("{")
        p = FakeP()
        with self.assertRaisesRegex(sb.StandbyError, "cannot be read"):
            self.go(p, FakeSvc(p, ["main"]))
        self.assertEqual(sb.warm(None, p, self.ctx, incoming=self.inc)["_promotion"]["state"], "refused")

    def test_the_warm_timer_is_turned_off_before_anything_moves(self):
        p = FakeP()
        self.go(p, FakeSvc(p, ["main", "shop"]))
        first = [c for c in p.calls if c[0] in ("systemctl", "docker", "rsync") and not {"inspect", "show", "ps"} & set(c)][0]     # what changes something
        self.assertEqual(first, ["systemctl", "disable", "--now", "paas-standby-warm.timer"])


if __name__ == "__main__":
    unittest.main()


@asroot.needed("changes owners")
@unittest.skipUnless(shutil.which("rsync"), "needs rsync")
class VolumesAcrossRemapRanges(unittest.TestCase):
    """0.24 (R11-30's residual): under userns-remap a container's uid N is host uid base+N, the volumes are shipped and
    restored with rsync --numeric-ids, and nothing compared the two servers' bases. A standby whose /etc/subuid gives
    Docker another range restored every file of every volume with the primary's numbers: in the containers they
    belonged to nobody (an app's uploads, the registry's blobs). 0.23 measured warm only between equal bases."""

    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        os.chmod(self.t, 0o755)

    said: dict = {}

    def tree(self, root: Path) -> dict:
        root.mkdir(parents=True)
        os.chown(root, 100000, 100000)
        (root / "uploads").mkdir()
        os.chown(root / "uploads", 100070, 100070)
        (root / "uploads" / "a.png").write_bytes(b"png")
        os.chown(root / "uploads" / "a.png", 100070, 100070)
        for k, v in self.said.items():
            os.setxattr(root / "uploads" / "a.png", k, v)
        (root / "suid").write_text("x")
        os.chown(root / "suid", 100000, 100000)
        os.chmod(root / "suid", 0o4755)
        (root / "host-root").write_text("x")           # not one of the primary's remapped ids: left as it is
        os.chown(root / "host-root", 0, 0)
        (root / "beyond").write_text("x")
        os.chown(root / "beyond", 165536, 165536)
        os.symlink("/etc/hostname", root / "link")
        os.chown(root / "link", 100001, 100001, follow_symlinks=False)
        return {"uploads/a.png": (100070, 100070)}

    def owners(self, root: Path) -> dict:
        out = {}
        for f in ["."] + sorted(str(x.relative_to(root)) for x in root.rglob("*")):
            st = os.lstat(root / f)
            out[f] = (st.st_uid, st.st_gid)
        return out

    def promote_with(self, there, here, hb_extra=True):
        inc = self.t / "in"
        heard(inc, 900, **({"remap_base": there} if hb_extra else {}))
        (inc / "etc").mkdir()
        (inc / "state").mkdir()
        self.tree(inc / "volumes" / "paas.shop.prod.uploads")
        ak = self.t / "authorized_keys"
        ak.write_text("restrict ssh-ed25519 BBBB paas-standby\n")
        t = self.t

        class P(FakeP):
            def run(self, argv, check=True, timeout=None):
                if argv[0] == "rsync":                  # the copy itself, for real: owners as rsync keeps them
                    self.calls.append(argv)
                    import subprocess
                    r = subprocess.run(argv, capture_output=True, text=True)
                    assert r.returncode == 0, r.stderr
                    return r
                if argv[:3] == ["docker", "volume", "create"]:
                    self.calls.append(argv)
                    v = t / "docker" / argv[-1]
                    v.mkdir(parents=True)
                    self.volumes[argv[-1]] = str(v)
                    return type("R", (), {"returncode": 0, "stdout": argv[-1], "stderr": ""})()
                return super().run(argv, check, timeout)
        fp = P()
        ctx = Ctx(self.t / "state")
        ctx.state.mkdir()
        ctx.remap = here or 0
        (self.t / "etcdst").mkdir()
        sb.promote(FakeSvc(fp, []), fp, ctx, "PROMOTE", incoming=inc, etc=self.t / "etcdst", start=False, probe=False,
                   authorized=ak)
        return self.owners(self.t / "docker" / "paas.shop.prod.uploads"), sb.promotion(inc)

    def test_a_standby_with_another_range_gives_the_files_its_own_ids(self):
        got, j = self.promote_with(100000, 231072)
        self.assertEqual(got["."], (231072, 231072))
        self.assertEqual(got["uploads"], (231142, 231142))
        self.assertEqual(got["uploads/a.png"], (231142, 231142))
        self.assertEqual(got["suid"], (231072, 231072))
        self.assertEqual(got["host-root"], (0, 0))
        self.assertEqual(got["beyond"], (165536, 165536))
        self.assertEqual(got["link"], (100001 - 100000 + 231072,) * 2)
        self.assertEqual(os.stat(self.t / "docker" / "paas.shop.prod.uploads" / "suid").st_mode & 0o7777, 0o4755)
        self.assertEqual(os.stat("/etc/hostname").st_uid, 0)       # the link's target was never touched

    def test_what_a_file_says_of_itself_comes_along(self):
        """A store of buckets keeps an object's type, checksum and owner in the file's attributes, and an app may have given a file an access
        list. A backup has them; the copy that is sent to a standby, and what a takeover puts in place, had not (R15-78)."""
        acl = brokeraccess.encode([(1, 6, brokeraccess.UNDEFINED), (2, 4, 100_033), (4, 4, brokeraccess.UNDEFINED), (0x10, 4, brokeraccess.UNDEFINED), (0x20, 0, brokeraccess.UNDEFINED)])
        self.said = {"user.etag": b"abc", "user.content-type": b"image/png", brokeraccess.ACCESS: acl}
        a, out = self.t / "vol", self.t / "sent"
        self.tree(a)
        for name, there in (("volumes/paas.shop.prod.uploads", True), ("hostdirs/x", True), ("git", False)):
            shutil.rmtree(out, True)
            subprocess.run(sb.rsync_argv({"name": name, "src": str(a)}, str(out), None), check=True, capture_output=True)
            f = next(x for x in out.rglob("a.png"))
            self.assertEqual({k: os.getxattr(f, k) for k in os.listxattr(f)} == self.said, there, name)
        self.promote_with(100000, 231072)
        f = self.t / "docker" / "paas.shop.prod.uploads" / "uploads" / "a.png"
        self.assertEqual((os.getxattr(f, "user.etag"), os.getxattr(f, "user.content-type")), (b"abc", b"image/png"))
        self.assertIn((2, 4, 231_105), brokeraccess.decode(os.getxattr(f, brokeraccess.ACCESS)), "whom the list names is a number as well")

    def test_the_same_range_on_both_servers_changes_nothing(self):
        got, j = self.promote_with(100000, 100000)
        self.assertEqual(got["uploads/a.png"], (100070, 100070))
        self.assertEqual(got["."], (100000, 100000))

    def test_a_primary_without_remap_and_a_standby_with_it(self):
        got, j = self.promote_with(None, 100000)
        self.assertEqual(got["host-root"], (100000, 100000))     # a container's root on the primary is base+0 here
        self.assertEqual(got["uploads/a.png"], (100070, 100070))  # was 100070 there: an id beyond 65535, left alone

    def test_the_primary_says_where_its_ids_start_with_every_heartbeat(self):
        ctx = Ctx(self.t / "state")
        ctx.remap = 100000
        (self.t / "state").mkdir()
        fp = FakeP()
        fp.routes_from_state = lambda c: {}
        fp.VERSION = "0.24.0-dev"
        with mock.patch.object(sb, "load_conf", lambda c: {"local_dir": str(self.t / "out")}), \
                mock.patch.object(sb, "streams", lambda p, c: []):
            sb.ship(fp, ctx)
        beat = json.loads((self.t / "state" / "standby" / "heartbeat" / "heartbeat.json").read_text())
        self.assertEqual(beat["remap_base"], 100000)

    def test_a_plan_says_when_the_primary_did_not_say(self):
        inc = self.t / "in"
        heard(inc, 900)
        (inc / "volumes" / "paas.shop.prod.uploads").mkdir(parents=True)
        ctx = Ctx(self.t / "state")
        ctx.remap = 100000
        fp = FakeP()
        plan = sb.plan_promote(FakeSvc(fp, []), fp, ctx, inc, probe=False)
        self.assertTrue(any("/etc/subuid" in s and "before 0.24" in s for s in plan["steps"]), plan["steps"])
        self.assertEqual(plan["blockers"], [])

