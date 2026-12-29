"""Docker's directory without what was in it (pctl/lostdata.py, R14-308): its disk was not mounted when the server started, or a volume was
removed by hand. Up to 0.26 a push went live on new, empty volumes meanwhile, and the doctor sent the owner to the backups."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import cmd_apps  # noqa: E402
import dockerdown  # noqa: E402
import jobs  # noqa: E402
import lostdata  # noqa: E402
import pctl  # noqa: E402
import services  # noqa: E402

DATA, CACHE, DB = "paas.shop.production.data", "paas.shop.production.cache", "paas-svc-main-data"
SPEC = {"app": "shop", "env": "production", "compose": {"volumes": {"data": {}, "cache": {}}}, "meta": {"backup_volumes": ["data"]}}


class Case(unittest.TestCase):
    """One app with two volumes and one database, and a Docker whose directory can become another one."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.t = Path(d.name)
        conf = self.t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{d.name}/state"\nrun_dir = "{d.name}/run"\nrepo_dir = "{d.name}/repo"\ndomain = "poc.test"\n'
                        f'age_identity = "{d.name}/keys/host.agekey"\n')
        self.ctx = pctl.Ctx(conf)
        self.home = self.t / "docker"
        self.home.mkdir()
        self.volumes, self.asked, self.said, self.silent = {DATA, CACHE, DB}, [], [], False
        self.apps, self.specs = [("shop", "production")], {"r1": SPEC}
        self.fstab, self.mounts = self.t / "fstab", self.t / "mountinfo"
        self.fstab.write_text("# /etc/fstab\nUUID=1 / ext4 defaults 0 1\n")
        self.mounts.write_text("22 1 254:1 / / rw,relatime - ext4 /dev/sda1 rw\n")
        for obj, name, new in ((dockerdown, "home", lambda: str(self.home)), (lostdata, "FSTAB", self.fstab), (lostdata, "MOUNTS", self.mounts),
                               (pctl, "run", self.run_), (pctl, "all_active", lambda ctx: self.apps),
                               (pctl, "stored_spec", lambda ctx, app, env, rid: self.specs.get(rid)),
                               (type(self.ctx), "active", lambda ctx, app, env: {"release": "r1"} if (app, env) in self.apps else None),
                               (type(self.ctx), "event", lambda ctx, kind, **kw: self.said.append((kind, kw)))):
            m = mock.patch.object(obj, name, new)
            m.start()
            self.addCleanup(m.stop)
        self.new_docker("one")

    def run_(self, cmd, **kw):
        self.assertEqual(cmd, ["docker", "volume", "ls", "-q"])
        self.asked.append(cmd)
        return SimpleNamespace(returncode=int(self.silent), stdout="\n".join(self.volumes), stderr="")

    def new_docker(self, number: str) -> None:
        (self.home / "engine-id").write_text(number)

    def disk(self, there: bool) -> None:
        """Docker's directory is on a disk of its own, as /etc/fstab says; it is mounted or not."""
        self.fstab.write_text(f"UUID=1 / ext4 defaults 0 1\nUUID=2 {self.home} ext4 defaults,nofail 0 2\n")
        self.mounts.write_text("22 1 254:1 / / rw - ext4 /dev/sda1 rw\n" + (f"30 22 8:16 / {self.home} rw - ext4 /dev/sdb rw\n" if there else ""))

    def look(self):
        return lostdata.look(pctl, self.ctx, lambda: [DB])

    def state(self) -> dict:
        return json.loads((self.ctx.state / lostdata.STATE).read_text())

    def goes_away(self, number="two"):
        """It was here, and at the next start Docker began in an empty directory."""
        self.look()
        self.new_docker(number)
        self.had, self.volumes = self.volumes, set()
        return self.look()


class Which(Case):
    def test_the_number_of_each_range_of_ids(self):
        self.assertEqual(lostdata.identity(), "one")
        for x, n in (("100000.100000", "two"), ("overlay2", "no"), ("231072.231072", "three")):
            (self.home / x).mkdir()
            (self.home / x / "engine-id").write_text(n + "\n")
        self.assertEqual(lostdata.identity(), "two three one", "a Docker that remaps users has its data in 100000.100000")

    def test_nobody_can_say(self):
        (self.home / "engine-id").unlink()
        self.assertIsNone(lostdata.identity())
        self.assertIsNone(self.look())
        self.assertFalse((self.ctx.state / lostdata.STATE).exists())


class Disks(Case):
    def off(self, *lines: str, path: str = "/srv/x/docker", mounted: tuple = ()) -> list[str]:
        self.fstab.write_text("\n".join(lines))
        self.mounts.write_text("22 1 254:1 / / rw - ext4 /dev/sda1 rw\n" + "".join(f"3{i} 22 8:1 / {m} rw shared:1 - ext4 /dev/sdb rw\n" for i, m in enumerate(mounted)))
        return lostdata.unmounted(path)

    def test_at_it_above_it_and_inside_it(self):
        for where in ("/srv/x/docker", "/srv/x", "/srv/x/", "/srv", "/srv/x/docker/volumes", "/srv/x/docker/100000.100000/volumes"):
            line = f"UUID=2 {where} ext4 defaults 0 2"
            self.assertEqual(self.off(line), [where])
            self.assertEqual(self.off(line, mounted=(where.rstrip("/"),)), [], where)

    def test_what_says_nothing_of_it(self):
        for line in ("UUID=2 /srv/xy ext4 defaults 0 2", "UUID=2 /srv/x/docker2 ext4 defaults 0 2", "UUID=2 none swap sw 0 0", "/swap /srv swap sw 0 0",
                     "#UUID=2 /srv/x ext4 defaults 0 2", "# UUID=2 /srv/x ext4 defaults 0 2", "UUID=2 /srv/x ext4 noauto,nofail 0 2", "UUID=2 /srv/x",
                     "UUID=2 /srv/x ext4 defaults,x-systemd.automount 0 0", "", "UUID=1 / ext4 defaults 0 1"):
            self.assertEqual(self.off(line), [], line)
        self.fstab.unlink()
        self.assertEqual(lostdata.unmounted("/srv/x/docker"), [])

    def test_names_as_they_are_written_there(self):
        line = r"UUID=2 /srv/my\040disk ext4 defaults 0 2"
        self.assertEqual(self.off(line, path="/srv/my disk/docker"), ["/srv/my disk"])
        self.assertEqual(self.off(line, path="/srv/my disk/docker", mounted=(r"/srv/my\040disk",)), [])

    def test_a_link_leads_to_the_disk(self):
        big = self.t / "big"
        big.mkdir()
        (self.t / "link").symlink_to(big)
        self.assertEqual(self.off(f"UUID=2 {big} ext4 defaults 0 2", path=f"{self.t}/link/docker"), [str(big)])


class Look(Case):
    def test_the_same_directory_costs_nothing(self):
        self.assertIsNone(self.look())
        self.assertEqual(self.state(), {"id": "one"})
        self.asked.clear()
        self.assertIsNone(self.look())
        self.assertEqual((self.asked, self.said), ([], []))

    def test_it_is_another_one_and_nothing_is_here(self):
        away = self.goes_away()
        self.assertEqual({k: v for k, v in away.items() if k != "since"}, {"volumes": 3, "disks": [], "mounted": False})
        self.assertEqual(self.state(), {"id": "one", "away": away})
        (kind, ev), = self.said
        self.assertEqual((kind, ev["ok"], ev["volumes"], ev["next"]), ("host.docker_data_away", False, 3, "pctl doctor"))
        self.assertIn("it is another one than before", ev["error"])
        self.assertEqual(self.look(), away)
        self.assertEqual(len(self.said), 1, "told once")
        self.assertEqual(lostdata.known(pctl, self.ctx), away)

    def test_the_disk_that_etc_fstab_names(self):
        self.disk(True)
        self.look()
        self.disk(False)
        away = self.goes_away()
        self.assertEqual(away["disks"], [str(self.home)])
        self.assertIn(f"/etc/fstab names a disk for {self.home}, and it is not mounted", lostdata.said(away))

    def test_it_is_there_again(self):
        since = self.goes_away()["since"]
        self.new_docker("one")
        self.volumes = {DATA, DB}
        self.assertIsNone(self.look())
        self.assertEqual(self.said[1:], [("host.docker_data_back", {"since": since, "volumes": 2, "missing": 1})])
        self.assertEqual((self.state(), lostdata.known(pctl, self.ctx)), ({"id": "one"}, None))

    def test_the_disk_is_mounted_over_a_docker_that_runs(self):
        """Then its number is the right one, and what Docker has is still nothing."""
        self.disk(False)
        since = self.goes_away()["since"]
        self.disk(True)
        self.new_docker("one")
        away = self.look()
        self.assertEqual(away, {"since": since, "volumes": 3, "disks": [], "mounted": True})
        self.assertIn("Docker still works in the empty one", lostdata.said(away))
        self.volumes = self.had
        self.assertIsNone(self.look())
        self.assertEqual([k for k, _ in self.said], ["host.docker_data_away", "host.docker_data_back"])

    def test_one_that_is_here_says_that_it_is_a_new_directory_and_no_more(self):
        """The backups were put back on a new server; or the owner begins with the first after the disk was lost for good."""
        self.goes_away()
        self.volumes = {DATA}
        self.assertIsNone(self.look())
        self.assertEqual(self.state(), {"id": "two"})
        self.volumes = {DB}
        self.new_docker("three")
        self.assertIsNone(self.look())
        self.assertEqual([k for k, _ in self.said], ["host.docker_data_away", "host.docker_data_back"], "never away: nothing is said")

    def test_never_seen_before(self):
        self.volumes = set()
        self.assertIsNone(self.look(), "each of them for itself: they may have been removed")
        self.assertFalse((self.ctx.state / lostdata.STATE).exists())
        self.disk(False)
        self.assertEqual(self.look()["disks"], [str(self.home)])

    def test_a_line_in_etc_fstab_that_never_meant_anything(self):
        self.disk(False)
        self.assertIsNone(self.look())
        self.new_docker("two")
        self.assertIsNone(self.look())
        self.apps, self.volumes = [], set()
        with mock.patch.object(self, "look", lambda: lostdata.look(pctl, self.ctx, list)):
            (self.ctx.state / lostdata.STATE).unlink()
            self.assertIsNone(self.look(), "a server without a volume, on its first look")
            self.assertEqual(self.state(), {"id": "two"})

    def test_a_server_whose_apps_keep_nothing(self):
        """What is deployed meanwhile is gone when the disk is back: its image was in the registry of the empty directory."""
        self.specs, self.volumes = {"r1": {"compose": {}, "meta": {}}}, set()

        def look():
            return lostdata.look(pctl, self.ctx, list)
        self.assertIsNone(look())
        self.new_docker("two")
        self.assertIsNone(look(), "nothing speaks of a disk")
        self.disk(False)
        self.new_docker("three")
        self.assertEqual(look()["volumes"], 0)
        self.assertNotIn("none of the", str(lostdata.findings(pctl, self.ctx)))
        self.disk(True)
        self.new_docker("two")
        self.assertIsNone(look())
        self.assertEqual([k for k, _ in self.said], ["host.docker_data_away", "host.docker_data_back"])

    def test_a_server_that_keeps_only_databases(self):
        """As root's own passes ask it: with the volumes a restore of each of them fills."""
        plane = {"name": "plane", "kind": "supabase", "volume": "paas-svc-plane-data", "container": "paas-svc-plane"}
        self.apps, self.volumes = [], {DB, "paas-svc-plane-data", "paas-svc-plane-config"}
        with mock.patch.object(services, "all_services", lambda ctx: [{"name": "main", "kind": "postgres", "volume": DB}, plane]):
            self.assertIsNone(services.docker_away(pctl, self.ctx))
            self.new_docker("two")
            self.volumes = set()
            self.assertEqual(services.docker_away(pctl, self.ctx)["volumes"], 3)

    def test_docker_does_not_answer(self):
        self.look()
        self.new_docker("two")
        self.silent = True
        self.assertIsNone(self.look())
        self.assertEqual(self.state(), {"id": "one"})
        self.silent = False
        self.volumes = set()
        away = self.look()
        self.silent = True
        self.assertEqual(self.look(), away)


class Refuse(Case):
    def refuse(self, spec=None):
        return lostdata.refuse(pctl, self.ctx, {**SPEC, **(spec or {})})

    def refusal(self) -> str:
        with self.assertRaises(pctl.PctlError) as c:
            self.refuse()
        return f"{c.exception} | {c.exception.hint}"

    def test_one_that_its_backups_have(self):
        self.look()
        self.volumes = {DB, CACHE}
        self.assertRegex(self.refusal(), r"the volume shop/production/data is not on this server any more.*\| pctl recovery files shop/production/data --put-back .*--new")

    def test_one_that_no_backup_takes_is_named(self):
        self.look()
        self.volumes = {DB, DATA}
        self.assertEqual(self.refuse(), ["cache"])
        self.volumes = {DB}
        self.assertIn("shop/production/data", self.refusal(), "the one that can come back first")

    def test_what_is_new_with_this_release_or_goes_with_it(self):
        self.look()
        self.volumes = {DB, DATA, CACHE}
        self.assertEqual(self.refuse({"compose": {"volumes": {"data": {}, "cache": {}, "uploads": {}}}}), [])
        self.volumes = {DB, CACHE}
        self.assertEqual(self.refuse({"compose": {"volumes": {"cache": {}}}}), [])
        self.assertEqual(self.refuse({"compose": {}}), [])

    def test_where_new_ones_are_right(self):
        self.look()
        self.volumes = {DB}
        self.assertEqual(self.refuse({"meta": {"seed": "production"}}), [])
        self.apps = [("shop", "pr-7")]
        self.assertEqual(self.refuse({"env": "pr-7"}), [])
        self.assertEqual(self.refuse({"env": "staging"}), [], "its first deploy")

    def test_docker_does_not_answer(self):
        self.look()
        self.silent = True
        self.assertEqual(self.refuse(), [], "the deploy itself will say so")


class Told(Case):
    def finding(self) -> dict:
        f, = lostdata.findings(pctl, self.ctx)
        return f

    def test_nothing_to_tell(self):
        self.look()
        self.assertEqual(lostdata.findings(pctl, self.ctx), [])

    def test_the_disk_first_and_the_backups_only_if_it_is_gone_for_good(self):
        self.disk(False)
        self.goes_away()
        f = self.finding()
        self.assertEqual((f["severity"], f["title"], f["subject"]), ("critical", "Docker's data is not on this server", "docker-data"))
        self.assertRegex(f["observations"][0], rf"^Docker's directory {self.home} has nothing of this server's data: /etc/fstab names")
        self.assertTrue(f["observations"][1].startswith("none of the 3 volumes of what serves is here. Nothing is deployed meanwhile"))
        self.assertIn("only if the disk is gone for good", f["observations"][2])
        self.assertEqual([a["command"] for a in f["actions"]][1:], ["reboot"])
        self.assertIn(f"findmnt -T {self.home}", f["actions"][0]["command"])
        self.assertNotIn("restore", json.dumps(f["actions"]))
        doc, _, section = lostdata.GONE.partition(", ")
        self.assertIn(f"## {section.strip(chr(34))}", (ROOT / doc).read_text(), "it is there to be read")

    def test_why_nothing_runs(self):
        """For `pctl status`. What is written down is of the last Docker that ran, and one that does not may wait for its disk."""
        why = lambda answers: lostdata.why(pctl, self.ctx, answers)
        self.look()
        self.assertEqual((why(True), why(False)), ("", ""))
        self.disk(False)
        self.assertEqual((why(True), why(False)), ("", f"Docker's directory {self.home} has nothing of this server's data: /etc/fstab names a disk for {self.home}, "
                                                       "and it is not mounted"))
        self.disk(True)
        self.goes_away()
        self.assertEqual((why(True), why(False)), (f"Docker's directory {self.home} has nothing of this server's data: it is another one than before", ""))

    def test_no_job_runs_on_nothing(self):
        self.goes_away()
        told = []
        with mock.patch.object(jobs, "tick", side_effect=AssertionError("a job ran")), mock.patch.object(pctl, "fenced_now", lambda ctx: None), \
                mock.patch.object(cmd_apps, "pctl", pctl):
            cmd_apps.cmd_jobs(self.ctx, SimpleNamespace(action="tick", words=[]), lambda o, h=None: told.append(o), "admin", "root")
        self.assertRegex(told[0]["skipped"], "^Docker's directory .* has nothing of this server's data")

    def test_what_is_put_back_goes_where_it_is_found(self):
        self.disk(False)
        self.goes_away()
        with self.assertRaises(pctl.PctlError) as c:
            lostdata.not_on_another_disk(pctl, self.ctx, "the data of main")
        self.assertIn("the data of main would be put on the wrong one", str(c.exception))
        self.assertIn(f"take its line for {self.home} out of /etc/fstab", c.exception.hint)
        self.fstab.write_text("UUID=1 / ext4 defaults 0 1\n")
        lostdata.not_on_another_disk(pctl, self.ctx, "the data of main")

    def test_no_disk_is_known(self):
        self.goes_away()
        lostdata.not_on_another_disk(pctl, self.ctx, "x")
        self.assertEqual(self.finding()["hypotheses"][0]["confidence"], "medium")

    def test_a_record_that_somebody_damaged(self):
        self.look()
        for text in ("{", "[]", "null", "[1]", '"x"', "7", '{"id": 7}', '{"id": ["one"], "away": 1}', '{"id": "one", "away": "x"}'):
            (self.ctx.state / lostdata.STATE).write_text(text)
            self.assertIsNone(lostdata.known(pctl, self.ctx), text)
            self.assertIsNone(self.look(), text)
        self.assertEqual(self.state(), {"id": "one", "away": "x"}, "it says nothing, and is asked no more")
        for x in ('{}', '{"disks": 7}', '{"disks": [7]}', '{"disks": {"a": 1}, "volumes": "x", "since": []}'):
            (self.ctx.state / lostdata.STATE).write_text(f'{{"id": "one", "away": {x}}}')
            self.assertEqual(self.finding()["severity"], "critical", x)
            lostdata.not_on_another_disk(pctl, self.ctx, "x")
            self.assertIsNone(self.look(), x)
            self.assertEqual(self.state(), {"id": "one"})


if __name__ == "__main__":
    unittest.main()
