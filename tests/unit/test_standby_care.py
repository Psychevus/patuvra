"""What a warm standby looks after beside the copying: engines that really follow, a primary that is still heard from, the way to
its owner, and what a takeover has to know of the other server. Found by a takeover between two installed servers
(release/evidence/review16/standby.txt): until then the standby had only ever run in a test, as one user on one machine."""
import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import fencing  # noqa: E402
import integrations  # noqa: E402
import pctl  # noqa: E402
import services  # noqa: E402
import standby as sb  # noqa: E402
import standbycare as care  # noqa: E402
import succession  # noqa: E402
from test_standby import KEY, Ctx, FakeP, FakeSvc, heard  # noqa: E402

IMAGE = "docker.io/library/postgres@sha256:" + "1" * 64
SEG = "0000000100000000000000"
NOW = 1_800_000_000


def done(rc=0, out="", err=""):
    return subprocess.CompletedProcess([], rc, out, err)


class Docker(FakeP):
    """FakeP with volumes that are folders, and one-off containers that leave behind what the real ones would."""

    def __init__(self, home: Path):
        super().__init__()
        self.home, self.images, self.labelled, self.units = home, set(), [], {}

    def run(self, argv, check=True, timeout=None, **kw):
        a = list(argv)
        if a[:3] == ["docker", "volume", "create"]:
            self.calls.append(a)
            v = self.home / a[-1]
            v.mkdir(parents=True, exist_ok=True)
            self.volumes[a[-1]] = str(v)
            return done(out=a[-1])
        if a[:3] == ["docker", "volume", "rm"]:
            self.calls.append(a)
            shutil.rmtree(self.volumes.pop(a[-1], str(self.home / "none")), ignore_errors=True)
            return done()
        if a[:3] == ["docker", "run", "--rm"] and "-v" in a:
            self.calls.append(a)
            d = Path(self.volumes[a[a.index("-v") + 1].split(":")[0]])
            if "sh" in a and sb.SIGNAL in a[-1]:
                (d / sb.SIGNAL).touch()
            return done()
        if a[:3] == ["docker", "ps", "-a"] and "label=paas.standby=true" in a:
            return done(out="\n".join(self.labelled))
        if a[:3] == ["docker", "image", "inspect"]:
            return done(0 if a[-1] in self.images else 1)
        if a[:2] == ["docker", "pull"]:
            self.calls.append(a)
            self.pulled_with = kw.get("env")
            return done() if "good" in a[-1] else done(1, err="toomanyrequests")
        if a[:2] == ["docker", "logs"]:
            return done(0 if a[-1] in self.containers else 1, err="LOG:  x\nFATAL:  could not open file \"base/5\"\nFATAL:  the database system is starting up")
        if a[0] == "systemctl" and "show" in a:
            return done(out=self.units.get(a[-1], "inactive"))
        return super().run(argv, check, timeout)


class Base(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        self.inc = self.t / "standby" / "incoming"
        self.p, self.ctx = Docker(self.t / "volumes"), Ctx(self.t / "state")
        self.ctx.state.mkdir()
        self.ctx.notify_conf = lambda: {}
        heard(self.inc, 10)
        self.tar = {}                                   # {service: how unpacking its base ends}
        for x in (mock.patch.object(os, "chown"), mock.patch.object(os, "fchown"), mock.patch.object(sb, "_piped", self.unpack)):
            x.start()
            self.addCleanup(x.stop)

    def unpack(self, argv, src, timeout):
        name = src.parents[2].name
        if self.tar.get(name):
            return self.tar[name]
        (self.t / "volumes" / f"paas-svc-{name}-data" / "PG_VERSION").write_text("17")
        return 0, ""

    def ship(self, name: str, base: str = "20261223T100000Z", start: str = SEG + "03", pitr: bool = True) -> None:
        d = self.inc / "state" / "services" / name
        d.mkdir(parents=True, exist_ok=True)
        (d / "service.json").write_text(json.dumps({"name": name, "kind": "postgres", "pitr": {"on": pitr}, "memory": "256m", "image": IMAGE}))
        b = self.inc / "wal" / name / "base" / base
        b.mkdir(parents=True, exist_ok=True)
        (b / "backup.json").write_text(json.dumps({"id": base, "started": "2026-12-23T10:00:00Z", "start_wal": start}))
        (b / "base.tar.gz").write_bytes(b"x")
        (self.inc / "wal" / name / "archive").mkdir(exist_ok=True)

    def warm(self, *names, lsn="0/5000000", rebuild=None):
        svc = FakeSvc(self.p, [])
        svc.recovering = {n: True for n in ("main", "shop", "old")}
        svc._exec = lambda p, eng, sql, timeout=None: f"t\t2026-12-23T10:01:00Z\t{lsn}"
        return sb.warm(svc, self.p, self.ctx, incoming=self.inc, rebuild=rebuild)


class Warm(Base):
    def test_a_first_try_that_failed_is_not_a_warm_engine(self):
        """The base was made as root's alone, the engine could not read it, and the empty volume it left was taken for a warm
        engine's on every run after that: no standby on an installed server ever became warm, and nothing said so."""
        self.ship("main")
        self.tar["main"] = (2, "tar: base.tar.gz: Permission denied")
        got = self.warm()["main"]
        self.assertEqual(got["state"], "failed")
        self.assertIn("Permission denied", got["why"])
        self.assertEqual(sb.copy_state(self.p, "paas-svc-main-data", self.p.volumes["paas-standby-main-archive"]), "half")
        self.assertNotIn(sb.warm_name("main"), self.p.containers)              # nothing is started on half a database
        self.tar.clear()
        got = self.warm()["main"]
        self.assertEqual((got["state"], got["created"]), ("replaying", True))
        self.assertIn(["docker", "volume", "rm", "paas-svc-main-data"], self.p.calls)     # what the first try left is not mixed in
        self.assertFalse(self.warm()["main"]["created"])                           # and from then on it is warm

    def test_the_empty_volume_an_older_version_left_is_not_a_warm_engines(self):
        self.ship("main")
        self.p.run(["docker", "volume", "create", "paas-svc-main-data"])
        self.assertEqual((self.warm()["main"]["created"], (self.t / "volumes" / "paas-svc-main-data" / "PG_VERSION").exists()), (True, True))

    def test_one_that_cannot_be_built_does_not_hold_up_the_others(self):
        self.ship("main")
        self.ship("shop")
        self.tar["main"] = (1, "no space left on device")
        got = self.warm()
        self.assertEqual({k: v["state"] for k, v in got.items()}, {"main": "failed", "shop": "replaying"})

    def test_an_engine_cut_off_while_its_base_was_unpacked_is_built_again(self):
        self.ship("main")
        with mock.patch.object(sb, "_piped", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.warm()
        (self.t / "volumes" / "paas-svc-main-data" / "HALF").write_text("half")
        self.assertEqual(self.warm()["main"]["state"], "replaying")
        self.assertFalse((self.t / "volumes" / "paas-svc-main-data" / "HALF").exists())

    def test_a_database_that_is_nobodys_copy_is_left_alone(self):
        self.ship("main")
        self.p.run(["docker", "volume", "create", "paas-svc-main-data"])
        (self.t / "volumes" / "paas-svc-main-data" / "PG_VERSION").write_text("17")
        got = self.warm()["main"]
        self.assertEqual(got["state"], "failed")
        self.assertIn("not a copy of the primary's", got["why"])
        self.assertIn("paas-svc-main-data", self.p.volumes)
        self.assertNotIn(sb.warm_name("main"), self.p.containers)

    def test_one_the_primary_deleted_goes_and_a_promoted_one_stays(self):
        self.ship("main")
        self.ship("old")
        self.warm()
        self.p.labelled = [sb.warm_name("main"), sb.warm_name("old")]
        shutil.rmtree(self.inc / "state" / "services" / "old")
        self.assertEqual(self.warm()["old"]["state"], "removed")
        self.assertNotIn("paas-svc-old-data", self.p.volumes)
        self.assertIn("paas-svc-main-data", self.p.volumes)
        self.ship("old")
        self.warm()
        (self.t / "volumes" / "paas-svc-old-data" / sb.SIGNAL).unlink()           # it left recovery: somebody's data now
        sb.discard(self.p, "old")
        self.assertIn("paas-svc-old-data", self.p.volumes)

    def test_a_state_that_has_not_arrived_deletes_nothing(self):
        self.ship("main")
        self.warm()
        self.p.labelled = [sb.warm_name("main")]
        shutil.rmtree(self.inc / "state")
        self.assertEqual(self.warm(), {})
        self.assertIn("paas-svc-main-data", self.p.volumes)

    def test_an_engine_that_stands_is_built_again_from_a_newer_base(self):
        self.ship("main")
        self.warm(lsn="0/5000000")
        self.ship("main", base="20261223T120000Z", start=SEG + "20")
        self.assertFalse(self.warm(lsn="0/5000000")["main"].get("rebuilt"))        # it may be on its way
        boot, bt = fencing.stamp()
        with mock.patch.object(sb, "_own_clock", lambda: (boot, bt + care.STANDING + 5)):
            got = self.warm(lsn="0/5000000")["main"]
        self.assertIn("no longer in the archive", got["rebuilt"])
        self.assertTrue(got["created"])
        self.assertEqual(json.loads((self.inc.parent / "engines.json").read_text())["main"]["base"], "20261223T120000Z")

    def test_rebuild_is_for_a_database_that_is_kept_warm_here(self):
        self.ship("main")
        self.warm()
        self.assertEqual(self.warm(rebuild="main")["main"]["rebuilt"], "asked for")
        with self.assertRaisesRegex(sb.StandbyError, "no database 'nope'.*main"):
            self.warm(rebuild="nope")

    def test_what_the_engine_gets_is_its_own_and_no_link_is_followed(self):
        src, victim, dst = self.t / "seg", self.t / "victim", self.t / "archive"
        src.write_text("wal")
        victim.write_text("root's")
        dst.mkdir()
        os.symlink(victim, dst / "x")
        sb._give(src, str(dst / "x"), 100070)
        self.assertEqual((victim.read_text(), (dst / "x").read_text(), (dst / "x").is_symlink()), ("root's", "wal", False))
        os.symlink(victim, self.t / "link")
        with self.assertRaises(OSError):
            sb._give(self.t / "link", str(dst / "y"), 100070)

    def test_why_it_does_not_answer_is_from_its_own_log(self):
        self.assertEqual(sb.trouble(self.p, "main"), "there is no recovering engine")
        self.p.containers.add(sb.warm_name("main"))
        self.assertIn('could not open file "base/5"', sb.trouble(self.p, "main"))


class Moves(unittest.TestCase):
    """Whether an engine moves is counted on this server's own clock, and only what is known makes it start again."""

    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)

    def at(self, now, boot="b1"):
        return care.Engines(pctl, self.t, (boot, now))

    def test_since_when_it_stands(self):
        e = self.at(100)
        e.built("main", "B1")
        e.seen("main", {"lsn": "0/3000000"})
        e.save(["main"])
        e = self.at(700)
        e.seen("main", {"lsn": "0/3000000"})
        self.assertEqual(e.stands("main"), 600)
        e.seen("main", {"lsn": None})                          # it does not answer now: it has not moved either
        self.assertEqual(e.stands("main"), 600)
        e.seen("main", {"lsn": "0/4000000"})
        self.assertEqual(e.stands("main"), 0)
        e.save(["main"])
        e = self.at(50_000, boot="b2")                         # this server was off: that is not the engine's time
        self.assertEqual(e.stands("main"), 0)
        e.seen("main", {"lsn": "0/4000000"})
        e.save(["main"])
        e = self.at(50_900, boot="b2")                         # and from then on it counts again
        e.seen("main", {"lsn": "0/4000000"})
        self.assertEqual(e.stands("main"), 900)
        e.save([])
        self.assertEqual(self.at(1).all, {})

    def test_when_it_is_built_again(self):
        base = {"id": "20261223T120000Z", "start_wal": SEG + "20"}
        rec = {"base": "20261223T100000Z", "lsn": "0/5000000", "starts": 0}
        self.assertIn("no longer in the archive", care.outdated(rec, care.STANDING, base))
        for why, r, stands, newest in (("it moves", rec, care.STANDING - 1, base), ("no newer base", {**rec, "base": base["id"]}, 9999, base),
                                       ("no base at all", rec, 9999, None), ("it is past that base", {**rec, "lsn": "0/21000000"}, 9999, base),
                                       ("nobody knows where it stands", {**rec, "lsn": None}, 9999, base)):
            with self.subTest(why):
                self.assertIsNone(care.outdated(r, stands, newest))
        self.assertIn("never answered", care.outdated({**rec, "lsn": None, "starts": care.TRIES}, care.STANDING, base))

    def test_segments_to_go(self):
        names = [SEG + "04", SEG + "05", SEG + "06", "0000000200000000000000" + "06", SEG + "07.partial", "00000002.history"]
        self.assertEqual(care.waiting(names, "0/5000028"), 2)          # 05 is being replayed, 06 waits, on whichever timeline
        self.assertEqual((care.waiting(names, None), care.segment("1/2000000"), care.segment("x")), (0, 0x102, None))


class WhoIsTold(Base):
    def test_a_silent_primary_is_told_once_and_its_return_once(self):
        for age in (10, care.SILENT, care.SILENT + 60, 5, 6):
            care.watch_primary(pctl, self.ctx, self.inc, age)
        self.assertEqual([k for k, _ in self.ctx.events], ["standby.primary_silent", "standby.primary_back"])
        care.watch_primary(pctl, self.ctx, self.inc, None)
        self.assertEqual(len(self.ctx.events), 2)

    def address(self):
        with mock.patch.object(sb, "INCOMING", self.inc):
            return care.primarys_address()

    def test_a_standby_without_an_address_tells_whom_the_primary_tells(self):
        self.assertEqual(self.address(), {})
        etc = self.inc / "etc"
        (etc / "integrations").mkdir(parents=True)
        (etc / "keys").mkdir()
        (etc / "platform.toml").write_text('[platform]\nnotify_url = "https://ntfy.example.com/x"\n')
        self.assertEqual(self.address()["notify_url"], "https://ntfy.example.com/x")
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}):
            self.assertEqual(self.address(), {})                          # not the broker's to read
        sb.journal_path(self.inc).write_text(json.dumps({"status": "running", "done": []}))
        self.assertEqual(self.address(), {})                              # it has taken over: the address is its own now

    @unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"), "needs age")
    def test_also_when_it_was_connected_in_bridge(self):
        etc = self.inc / "etc"
        (etc / "integrations").mkdir(parents=True)
        (etc / "keys").mkdir()
        ident = etc / "keys" / integrations.KEY_NAME
        subprocess.run(["age-keygen", "-o", str(ident)], check=True, capture_output=True)
        to = subprocess.run(["age-keygen", "-y", str(ident)], check=True, capture_output=True, text=True).stdout.strip()
        sealed = subprocess.run(["age", "-r", to], input=json.dumps({"url": "https://hooks.example.com/y", "format": "slack"}).encode(),
                                check=True, capture_output=True).stdout
        (etc / "integrations" / "notify.age").write_bytes(sealed)
        self.assertEqual({k: v for k, v in self.address().items() if k != "notify_source"},
                         {"notify_url": "https://hooks.example.com/y", "notify_format": "slack"})

    def test_the_platform_asks_there_last(self):
        with mock.patch.object(care, "primarys_address", lambda: {"notify_url": "https://ntfy.example.com/p"}), \
                mock.patch.object(integrations, "SECRET_DIR", self.t / "none"):
            c = types.SimpleNamespace(p={"notify_url": ""}, _notify_ig=None)
            self.assertEqual(pctl.Ctx.notify_conf(c)["notify_url"], "https://ntfy.example.com/p")
            c.p["notify_url"] = "https://ntfy.example.com/own"
            self.assertEqual(pctl.Ctx.notify_conf(c)["notify_url"], "https://ntfy.example.com/own")


class Images(Base):
    def test_they_are_fetched_ahead_with_the_primarys_sign_ins(self):
        (self.inc / "facts").mkdir()
        (self.inc / "facts" / "facts.json").write_text(json.dumps({"images": [
            "127.0.0.1:5000/shop@sha256:1", "docker.io/good/a@sha256:2", "docker.io/bad/b@sha256:3", "docker.io/here/c@sha256:4", "--privileged", 7]}))
        self.p.images = {"docker.io/here/c@sha256:4"}
        self.assertEqual(care.fetch_images(self.p, self.inc, NOW), ["docker.io/good/a@sha256:2"])
        self.assertEqual(self.p.pulled_with["DOCKER_CONFIG"], str(self.inc / "etc" / "docker"))
        self.assertEqual(care.images_missing(self.p, self.inc.parent), {"docker.io/bad/b@sha256:3": "toomanyrequests"})
        pulls = lambda: len([c for c in self.p.calls if "bad" in c[-1]])
        care.fetch_images(self.p, self.inc, NOW + care.RETRY - 1)
        self.assertEqual(pulls(), 1)                                      # a registry that says no is not asked every minute
        care.fetch_images(self.p, self.inc, NOW + care.RETRY)
        self.assertEqual(pulls(), 2)


    def silent_registry(self):
        run = self.p.run

        def pull(argv, check=True, timeout=None, **kw):
            if argv[:2] == ["docker", "pull"] and "silent" in argv[-1]:
                self.p.calls.append(argv)
                raise subprocess.TimeoutExpired(argv, timeout)
            return run(argv, check, timeout, **kw)
        self.p.run = pull

    def test_a_registry_that_never_answers_costs_one_wait_and_is_told(self):
        """It took the connection and said nothing: the pass ended there after half an hour, with nothing written down, and the next
        one began with the same image."""
        (self.inc / "facts").mkdir()
        (self.inc / "facts" / "facts.json").write_text(json.dumps({"images": ["silent.x.test/a@sha256:1", "silent.x.test/b@sha256:2", "docker.io/good/c@sha256:3"]}))
        self.silent_registry()
        self.assertEqual(care.fetch_images(self.p, self.inc, NOW), ["docker.io/good/c@sha256:3"])
        self.assertEqual(len([c for c in self.p.calls if "silent" in c[-1] and c[1] == "pull"]), 1)
        lack = care.images_missing(self.p, self.inc.parent)
        self.assertEqual(lack["silent.x.test/a@sha256:1"], "it did not arrive within 30 minutes")
        self.assertIn("did not answer for the image before", lack["silent.x.test/b@sha256:2"])

    def test_nor_does_it_end_a_takeover(self):
        self.silent_registry()
        spec = {"compose": {"services": {"web": {"image": "silent.x.test/a@sha256:1"}, "job": {"image": "docker.io/good/c@sha256:3"}}}}
        with mock.patch.object(succession, "_active", lambda p, c: [("shop", "production", spec)]):
            self.assertEqual(succession.pull(self.p, self.ctx), ["shop/production: silent.x.test/a (it did not arrive within 15 minutes)"])

    def test_the_databases_follow_while_an_image_is_on_its_way(self):
        """One unit does both, and its timer starts it only when it has ended: a large image, or a registry that hangs, was as long a
        pause in what the databases replay."""
        import cmd_platform
        turns = []

        def slow(p, incoming, now):
            for _ in range(2000):
                if len(turns) >= 3:
                    return
                time.sleep(0.005)
            self.fail("nothing followed meanwhile")
        args = types.SimpleNamespace(action="warm", rebuild="main")
        with mock.patch.multiple(sb, BEAT_EVERY=0.001, waiting=lambda: True, warm=lambda svc, p, c, rebuild=None: turns.append(rebuild) or {}), \
                mock.patch.multiple(care, tell_bridge=lambda p, c: None, fetch_images=slow), \
                mock.patch.object(pctl, "locked", lambda *a, **k: contextlib.nullcontext()), mock.patch.object(cmd_platform, "pctl", pctl):
            self.assertEqual(cmd_platform.cmd_standby(self.ctx, args, lambda *a: None, "admin", "root"), 0)
        self.assertEqual(turns[:3], ["main", None, None])                    # what was asked for is done once


class WhatIsSaid(Base):
    def say(self, **here):
        return [(f["severity"], f["title"]) for f in care.findings({"heartbeat": {"age": 5}, "services": {}, "incoming": "/x", **here})]

    def test_the_standbys_own_findings(self):
        self.assertEqual(self.say(), [])
        self.assertEqual(self.say(timer=False), [("high", "Nothing keeps the standby warm: its timer is off")])
        self.assertEqual(self.say(heartbeat=None), [("medium", "The standby has received nothing yet")])
        self.assertEqual(self.say(heartbeat={"age": care.SILENT}), [("high", "The primary is silent")])
        self.assertEqual(self.say(older="0.27.0 runs here, 0.28.0 on the primary"), [("medium", "This standby runs an older release than its primary")])
        self.assertEqual(self.say(images_missing={"a@sha256:1": "no"}), [("medium", "Images the primary runs cannot be pulled here")])
        follows = {"in_recovery": True, "waiting": 1, "stands": 9999}                 # nothing is written there: it has nothing to do
        self.assertEqual(self.say(services={"main": follows}), [])
        self.assertEqual(self.say(services={"main": {**follows, "waiting": 2}}), [("high", "main is not kept warm here")])
        self.assertEqual(self.say(services={"main": {"in_recovery": None, "why": "x"}}), [("high", "main is not kept warm here")])
        self.assertEqual(self.say(promotion={"status": "running"}, timer=False), [("critical", "A promotion was started here and is not finished")])
        self.assertEqual(self.say(promotion={"status": "done"}, heartbeat=None), [("low", "The copy this server was made from is still here")])

    def test_a_standby_that_was_not_upgraded_with_its_primary_says_so(self):
        self.ship("main")
        hb = json.loads((self.inc / "heartbeat" / "heartbeat.json").read_text())
        for here, there, want in (("0.27.0", "0.28.0", True), ("0.9.0", "0.28.0", True), ("0.28.0", "0.28.0", False), ("0.28.1", "0.28.0", False), ("0.28.0", None, False)):
            (self.inc / "heartbeat" / "heartbeat.json").write_text(json.dumps({**hb, "version": there}))
            self.p.VERSION = here
            with self.subTest(here=here, there=there):
                plan = sb.plan_promote(FakeSvc, self.p, self.ctx, self.inc, probe=False)
                self.assertEqual("upgrade this server first" in plan["steps"][0], want)

    def test_bridge_may_look_at_what_is_sent(self):
        """Made with a mode of its own, the directory shut Bridge's broker out: "Bridge cannot reach files it needs" on every primary."""
        made = []
        self.p.ensure_dir = lambda d, mode, **kw: (made.append(d), Path(d).mkdir())
        with mock.patch.object(care, "facts", lambda p, c, v: {"v": 1}):
            care.write_facts(self.p, self.ctx, self.t / "facts", [])
        self.assertEqual((made, json.loads((self.t / "facts" / "facts.json").read_text())), ([self.t / "facts"], {"v": 1}))

    def test_bridge_is_told_what_only_root_sees(self):
        """Its broker may not enter root's directory, and asked there all the same: its whole doctor ended in an error."""
        rec = {"state": "confirmed", "why": "the standby answered that it took over", "restart_policies": {"a": "always"}}
        with mock.patch.object(sb, "INCOMING", self.t / "none"), mock.patch.object(fencing, "fenced", lambda c: rec):
            care.tell_bridge(self.p, self.ctx)
        with mock.patch.object(self.p, "in_broker", lambda: True), mock.patch.object(fencing, "fenced", side_effect=PermissionError):
            got = care.role(self.p, self.ctx)
            self.assertEqual(care.fence(self.p, self.ctx)["state"], "confirmed")
        self.assertEqual((got["waiting"], got["fence"]["why"], len(got["findings"])), (False, rec["why"], 1))
        self.assertNotIn("restart_policies", got["fence"])

    def test_the_doctor_of_a_standby_names_what_does_not_follow(self):
        self.ship("main")
        with mock.patch.object(sb, "INCOMING", self.inc):
            got = care.role(self.p, self.ctx)
        self.assertTrue(got["waiting"])
        self.assertIn("main is not kept warm here", [f["title"] for f in got["findings"]])

    def test_a_server_that_took_over_asks_for_no_engine_any_more(self):
        """Told to Bridge every minute: it looked for engines, their logs and their archives long after it had taken over."""
        self.ship("main")
        sb.journal_path(self.inc).write_text(json.dumps({"status": "done"}))
        here = "The copy this server was made from is still here"
        with mock.patch.object(sb, "INCOMING", self.inc), mock.patch.object(sb, "standby_status", side_effect=AssertionError("asked")):
            got = care.role(self.p, self.ctx)
        self.assertEqual((got["waiting"], [f["title"] for f in got["findings"]]), (False, [here]))
        self.assertIn(str(self.inc), str(got["findings"]))
        shutil.rmtree(self.inc)
        with mock.patch.object(sb, "INCOMING", self.inc):
            self.assertEqual(care.role(self.p, self.ctx)["findings"], [])               # its owner removed the copy

    def test_an_ordinary_server_gets_no_such_file(self):
        with mock.patch.object(sb, "INCOMING", self.t / "none"), mock.patch.object(fencing, "fenced", lambda c: None):
            care.tell_bridge(self.p, self.ctx)
        self.assertFalse((self.ctx.state / care.ROLE).exists())

    def test_what_the_primary_has_to_say_reaches_bridge(self):
        """standby.json is root's alone, so to Bridge no server had a standby: that the copies failed, or that the standby had
        taken over, stood in the terminal's doctor only (0.23 to 0.26)."""
        sb.conf_path(self.ctx).parent.mkdir(parents=True, exist_ok=True)
        sb.conf_path(self.ctx).write_text(json.dumps({"host": "203.0.113.9", "port": 22}))
        (self.ctx.state / "standby").mkdir()
        (self.ctx.state / "standby" / "ship.json").write_text(json.dumps({"wal/main": {"ok": False, "error": "no route to host"}}))
        with mock.patch.object(sb, "INCOMING", self.t / "none"):
            care.tell_bridge(self.p, self.ctx)
            sb.conf_path(self.ctx).write_text("{")
            damaged = care.role(self.p, self.ctx)["findings"]
        with mock.patch.object(self.p, "in_broker", lambda: True):
            f, = care.role(self.p, self.ctx)["findings"]
        self.assertEqual((f["severity"], f["title"]), ("high", "The standby is behind on wal/main"))
        self.assertIn("starts nothing", damaged[0]["title"])

    def test_a_fence_outlives_the_pairing(self):
        with mock.patch.object(fencing, "fenced", lambda c: {"state": "confirmed", "why": "lease", "at": "x"}):
            f, = sb.primary_status(self.p, self.ctx)["findings"]
        self.assertIn("is fenced", f["title"])
        self.assertEqual(sb.primary_status(self.p, self.ctx), {"paired": False, "findings": []})

    def test_the_status_of_a_primary_whose_fence_has_not_run_does_not_say_fenced(self):
        rows = {"heartbeat": {"ok": False, "took_over": True, "ts": "x"}}
        self.assertIn("must stop", sb.ship_findings(rows)[0]["title"])
        self.assertIn("must stop", sb.ship_findings(rows, {"state": "failed", "error": "3 run"})[0]["title"])
        f = sb.ship_findings(rows, {"state": "confirmed"})[0]
        self.assertEqual(f["title"], "The standby took over: this server is fenced")
        self.assertIn("After a takeover", f["action"])
        self.assertIn("After a takeover", (ROOT / "docs/standby.md").read_text())
        self.assertEqual(sb.ship_findings({}, {"state": "confirmed", "why": "lease expired"})[0]["title"],
                         "This server is fenced: its apps and databases are stopped")


@unittest.skipUnless(shutil.which("rrsync"), "needs rrsync (rsync 3.2.4+)")
class TheWriteOnlyEndpoint(unittest.TestCase):
    """Through the real rrsync, as sshd starts it: it refuses options rsync knows, and a shipment it refuses is no shipment."""

    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        (self.t / "in").mkdir()
        self.ssh = self.t / "ssh"
        self.ssh.write_text(f'#!/bin/sh\nshift 3\nSSH_ORIGINAL_COMMAND="$*" SSH_CONNECTION="192.0.2.1 1 192.0.2.2 22" exec rrsync -wo {self.t}/in\n')
        self.ssh.chmod(0o755)
        (self.t / "src").mkdir()

    def ship(self, **extra):
        r = subprocess.run(sb.rsync_argv({"name": "hostdirs/%2Fsrv%2Fmedia", "src": str(self.t / "src"), "delete": True, **extra}, "root@h:",
                                         [str(self.ssh)]), capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_a_file_written_again_in_the_same_second_is_copied_again(self):
        f, there = self.t / "src" / "state.json", self.t / "in" / "hostdirs" / "%2Fsrv%2Fmedia" / "state.json"
        f.write_text("aaaa")
        os.utime(f, ns=(1_800_000_000_100_000_000,) * 2)
        self.ship()
        f.write_text("bbbb")
        os.utime(f, ns=(1_800_000_000_900_000_000,) * 2)
        self.ship(exclude=["/keys/standby/"])
        self.assertEqual(there.read_text(), "bbbb")

    def test_a_directorys_name_travels_whole(self):
        for path in ("/srv/media", "/srv/a b/ü%", "/srv/x/../y"):
            self.assertEqual(care.dir_of(care.dir_stream(path).removeprefix("hostdirs/")), path)
            self.assertEqual(care.dir_stream(path).count("/"), 1)


class Accepts(Base):
    def accept(self, **kw):
        with mock.patch.object(shutil, "which", lambda n: "/usr/bin/" + n):
            return sb.accept(self.p, KEY, "203.0.113.10", incoming=self.inc, authorized=self.t / "keys", **kw)

    def test_it_switches_on_what_keeps_it_warm_and_what_tells(self):
        self.p.units = {care.TIMER: "active"}
        self.assertTrue(self.accept()["warm"])
        on = [c[-1] for c in self.p.calls if c[:3] == ["systemctl", "enable", "--now"]]
        self.assertEqual(on, ["paas-standby-warm.timer", "paas-watchdog.timer", "paas-audit.timer"])
        self.p.units = {}
        self.assertFalse(self.accept()["warm"])

    def test_a_server_with_a_life_of_its_own_is_no_standby(self):
        with self.assertRaisesRegex(sb.StandbyError, "shop/production.*fresh installation"):
            self.accept(own=["shop/production"])
        sb.journal_path(self.inc).write_text(json.dumps({"status": "done", "done": []}))
        with self.assertRaisesRegex(sb.StandbyError, "After a takeover"):
            self.accept()
        self.assertFalse((self.t / "keys").exists())


class Shipped(Base):
    def test_a_minutes_copy_is_due_after_fifty_nine_seconds(self):
        """The timer comes every minute, not to the second: a copy 59 s old was "not due", and every second minute was left out.
        Measured: 100 seconds of writes lost where 60 were on the way."""
        ran = []
        self.p.VERSION, self.p.routes_from_state = "0", lambda c: {}
        run = self.p.run
        self.p.run = lambda a, **kw: ran.append(a) or done() if a[0] == "rsync" else run(a, **kw)
        s = [{"name": "wal/main", "src": "/x", "every": 60}, {"name": "etc", "src": "/y", "every": 900}]
        with mock.patch.object(sb, "load_conf", lambda c: {"local_dir": str(self.t / "out")}), mock.patch.object(sb, "streams", lambda p, c: s), \
                mock.patch.object(succession, "remap", lambda c: None):
            sb.ship(self.p, self.ctx, now=1000)
            got = [sb.ship(self.p, self.ctx, now=1000 + n)["shipped"] for n in (30, 59, 118, 890)]
        self.assertEqual(got, [[], ["wal/main"], ["wal/main"], ["wal/main", "etc"]])

    def test_a_new_release_goes_at_once(self):
        """Every write reached the standby within two minutes, the release that wrote it within fifteen: a takeover right after a
        deploy served the new data with the code before it."""
        s = [{"name": "state", "src": "/x", "every": 900, "changed": 0}, {"name": "etc", "src": "/y", "every": 900}]
        self.p.VERSION, self.p.routes_from_state = "0", lambda c: {}
        run = self.p.run
        self.p.run = lambda a, **kw: done() if a[0] == "rsync" else run(a, **kw)
        with mock.patch.object(sb, "load_conf", lambda c: {"local_dir": str(self.t / "out")}), mock.patch.object(sb, "streams", lambda p, c: s), \
                mock.patch.object(succession, "remap", lambda c: None):
            sb.ship(self.p, self.ctx, now=1000)
            got = []
            for at, changed in ((1060, 990), (1120, 1100), (1180, 1100), (1240, 9999)):      # before the copy; after; seen; a clock that was ahead
                s[0]["changed"] = changed
                got.append(sb.ship(self.p, self.ctx, now=at)["shipped"])
        self.assertEqual(got, [[], ["state"], [], []])

    def test_which_copies_a_release_needs(self):
        import standalone
        self.ctx.env_dir = lambda app, env: self.ctx.state / "apps" / app / env
        d = self.ctx.env_dir("shop", "production")
        d.mkdir(parents=True)
        (d / "active.json").write_text("{}")
        os.utime(d / "active.json", (1234, 1234))
        self.p.all_active, self.p.host_dir_paths = (lambda c: [("shop", "production"), ("shop", "gone")]), lambda c: []
        self.p.volumes["paas-registry"] = str(self.t / "registry")
        (self.t / "git").mkdir()
        run = self.p.run
        self.p.run = lambda a, *x, **kw: done(out=json.dumps([{"Mountpoint": "/r", "Labels": {}}])) if a[:3] == ["docker", "volume", "inspect"] else run(a, *x, **kw)
        import backuprun
        with mock.patch.object(standalone, "registry_name", lambda p: standalone.REGISTRY_NAMES[0]), mock.patch.object(standalone, "STATE_REPO", self.t / "git"), \
                mock.patch.object(backuprun, "volumes", lambda p, c: ["paas.shop.production.data"]), mock.patch.object(services, "all_services", lambda c: []):
            every = {x["name"]: x for x in sb.streams(self.p, self.ctx)}
        got = {name: x.get("changed") for name, x in every.items()}
        self.assertIn("/docker-data.json", every["state"]["exclude"], "each server knows its own Docker, and not the other one's")
        self.assertEqual({k for k, v in got.items() if v == 1234}, {f"volumes/{standalone.REGISTRY_NAMES[0]}", "git", "state", "facts"})
        self.assertIsNone(got["volumes/paas.shop.production.data"])
        self.assertLess(list(got).index(f"volumes/{standalone.REGISTRY_NAMES[0]}"), list(got).index("state"))      # the image before the word of it

    def test_what_cannot_be_said_is_a_copy_that_failed(self):
        self.p.VERSION, self.p.routes_from_state = "0", lambda c: {}

        def boom():
            raise OSError(28, "No space left on device")
        s = [{"name": "facts", "src": str(self.t), "every": 900, "make": boom}]
        with mock.patch.object(sb, "load_conf", lambda c: {"local_dir": str(self.t / "out")}), mock.patch.object(sb, "streams", lambda p, c: s), \
                mock.patch.object(succession, "remap", lambda c: None):
            self.assertEqual(sb.ship(self.p, self.ctx)["failed"], ["facts"])


if __name__ == "__main__":
    unittest.main()
