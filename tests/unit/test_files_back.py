"""`pctl recovery files` (pctl/filesback.py): what an app kept in a volume or in a directory it was given, out of a backup into a
new directory, or a volume that is gone into its place.

Until 0.27 the runbook asked restic for the path the volume has today. Docker names its directory after the ids it gives the
containers, so on a server that was restored from its backups that path is in no snapshot of before: "0 files", exit code 0
(R14-211). A SQLite file came as it was read while the app wrote it. restic is a stand-in here that copies directories; the
real one is asked in poc/lost-server-guest.sh."""
import contextlib
import io
import json
import os
import shutil
import sqlite3
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import asroot  # noqa: E402
from test_backuprun import Server, done, pctl  # noqa: E402

import bringback  # noqa: E402
import filesback  # noqa: E402
import making  # noqa: E402
import newvolumes  # noqa: E402
import recovery  # noqa: E402
import succession  # noqa: E402

HERE, THERE = "/var/lib/docker/700000.700000/volumes", "/var/lib/docker/100000.100000/volumes"
VOL = "paas.shop.production.data"
STAGE = "/var/lib/paas-ledger/sqlite-copies"


class Case(Server):
    """A repository with two nights: the older one is of the server before this one."""

    def setUp(self):
        super().setUp()
        self.repo, self.asked, self.listed, self.moved, self.volumes = self.t / "repository", [], [], [], {VOL: f"{HERE}/{VOL}/_data"}
        self.patch(pctl, "run", self.restic)
        self.patch(succession, "renumber", lambda root, users, groups, shift, **kw: (self.moved.append((root, shift)), 0)[1])
        self.patch(succession, "remap", lambda ctx: 700000)
        self.new = self.night("rp-20261222T031502Z-bbbbbbbb", "2026-12-22T03:15:02Z", "b" * 64, HERE, 700000)
        self.old = self.night("rp-20261221T031502Z-aaaaaaaa", "2026-12-21T03:15:02Z", "a" * 64, THERE, 100000)
        self.points = [self.new, self.old]
        self.patch(recovery, "points", lambda p, ctx: self.points)

    def night(self, pid, ts, snap, volumes, base, **files) -> dict:
        d = self.repo / snap / f"{volumes}/{VOL}/_data".lstrip("/")
        (d / "sub").mkdir(parents=True)
        (d / "photo.jpg").write_text(pid)
        (d / "sub" / "app.db").write_bytes(b"SQLite format 3\0" + b"torn" * 300)
        (d / "sub" / "app.db-wal").write_bytes(b"of the torn one")
        (d / "log.txt").write_text("half a li")
        whole = self.repo / snap / STAGE.lstrip("/") / ("c" * 32) / "db"
        whole.parent.mkdir(parents=True)
        with contextlib.closing(sqlite3.connect(whole)) as con, con:
            con.execute("CREATE TABLE t(x)")
            con.execute("INSERT INTO t VALUES(?)", (pid,))
        src = f"{volumes}/{VOL}/_data"
        return {"v": 1, "id": pid, "ts": ts, "status": "complete", "remap_base": base, "files": {
            "snapshot": snap, "paths": ["/etc/paas", "/var/lib/paas", src, f"{volumes}/paas-svc-main-data/_data"], "host_dirs": [],
            "sqlite": [{"path": f"{src}/sub/app.db", "copy": f"{STAGE}/{'c' * 32}/db", "bytes": 100}],
            "in_motion": [f"{src}/log.txt", f"{src}/sub/app.db", f"{src}/sub/app.db-wal", "/srv/other/x"], **files}}

    def restic(self, cmd, **kw):
        self.asked.append(cmd)
        if cmd[:2] == ["restic", "restore"]:
            snap, _, src = cmd[2].partition(":")
            at, dst = self.repo / snap / src.lstrip("/"), Path(cmd[cmd.index("--target") + 1])
            if not at.is_dir():
                raise pctl.PctlError(f"path {src}: not found")
            found = [f for f in at.rglob("*") if f.is_file()]
            if "--dry-run" not in cmd:
                only = [cmd[i + 1].strip("/") for i, x in enumerate(cmd) if x == "--include"]
                dst.mkdir(mode=0o700, exist_ok=True)
                for x in only or [f.name for f in at.iterdir()]:
                    if (at / x).exists():
                        shutil.copytree(at / x, dst / x) if (at / x).is_dir() else shutil.copy2(at / x, dst / x)
            return done('{"message_type":"status"}\n' + json.dumps({"message_type": "summary", "total_files": len(found), "total_bytes": sum(f.stat().st_size for f in found)}) + "\n")
        if cmd[:2] == ["restic", "ls"]:
            return done(json.dumps({"path": cmd[-1], "type": "dir", "mode": 0o750, "uid": os.getuid(), "gid": os.getgid()}))
        if cmd[:2] == ["restic", "snapshots"]:
            return done(json.dumps(self.listed))
        if cmd[:3] == ["docker", "volume", "inspect"]:
            return done(self.volumes[cmd[-1]] + "\n") if cmd[-1] in self.volumes else done(rc=1)
        if cmd[:2] == ["docker", "ps"]:
            return done("shop-production-1-web-1\n" if f"volume={VOL}" in cmd or {"label=paas.app=shop", "label=paas.env=production"} <= set(cmd) else "")
        return done()

    def take(self, name=VOL, to=None, since=None) -> dict:
        return filesback.take(pctl, self.ctx, name, str(to or self.t / "back"), since, "root")

    def refused(self, *a, **kw) -> str:
        with self.assertRaises(pctl.PctlError) as c:
            self.take(*a, **kw)
        return f"{c.exception} | {c.exception.hint}"


class Volume(Case):
    def test_it_comes_as_it_was_into_a_directory_of_its_own(self):
        self.addCleanup(os.umask, os.umask(0o022))                       # pctl's own is 077: it does not hang on that
        got = self.take()
        d = self.t / "back" / VOL
        self.assertEqual((got["to"], got["point"], got["files"], got["sqlite"]), (str(d), self.new["id"], 4, 1))
        self.assertEqual((d / "photo.jpg").read_text(), self.new["id"])
        with contextlib.closing(sqlite3.connect(d / "sub" / "app.db")) as con:
            self.assertEqual(con.execute("SELECT x FROM t").fetchone(), (self.new["id"],), "the copy SQLite made, not the file as it was read")
        self.assertEqual(sorted(x.name for x in (d / "sub").iterdir()), ["app.db"], "a journal belongs to the file that was replaced")
        self.assertEqual([x.name for x in (self.t / "back").iterdir()], [VOL], "nothing of the way there stays")
        self.assertEqual(((self.t / "back").stat().st_mode & 0o777, d.stat().st_mode & 0o777), (0o700, 0o750))
        self.assertEqual(got["as_read"], {"log.txt": "written while the backup read it"})
        self.assertEqual(self.moved, [(str(d), None)])

    def test_asked_for_as_the_app_s_own_file_names_it(self):
        self.assertEqual(self.take("shop/production/data")["name"], VOL)

    def test_the_server_before_had_its_volumes_elsewhere_and_other_owners(self):
        for i, since in enumerate((self.old["id"], "rp-20261221", "2026-12-21")):
            got = self.take(to=self.t / f"b{i}", since=since)
            self.assertEqual((got["point"], Path(got["to"], "photo.jpg").read_text()), (self.old["id"],) * 2)
            self.assertEqual(self.moved[-1], (got["to"], (100000, 700000)))
            self.assertIn(f"{HERE}/{VOL}/_data/FILE", got["next"][0], "it goes where the volume is now")

    def test_the_newest_that_has_it(self):
        self.new["files"]["paths"] = ["/etc/paas"]
        self.assertEqual(self.take()["point"], self.old["id"])
        self.assertIn("no backup of 2026-12-22 has", self.refused(to=self.t / "b2", since="2026-12-22"))

    def test_a_night_whose_files_were_not_stored_is_passed_over(self):
        self.new["files"] = {"snapshot": None, "paths": self.new["files"]["paths"]}
        self.assertEqual(self.take()["point"], self.old["id"])

    def test_what_went_wrong_with_a_database_is_said_and_the_rest_comes(self):
        shutil.rmtree(self.repo / ("b" * 64) / STAGE.lstrip("/") / ("c" * 32))
        got = self.take()
        self.assertEqual((got["sqlite"], sorted(got["as_read"])), (0, ["log.txt", "sub/app.db", "sub/app.db-wal"]))
        self.assertIn("consistent copy of sub/app.db is missing", got["as_read"]["sub/app.db"])
        said = filesback.said(got, pctl.fmt_bytes)
        self.assertIn("maybe not whole: sub/app.db (", said)
        self.assertNotIn("whole\n\n", said.replace("maybe not whole", ""))

    def test_the_steps_name_what_is_there(self):
        nxt = self.take()["next"]
        self.assertIn("docker stop shop-production-1-web-1;", nxt[1])
        self.assertIn("docker start shop-production-1-web-1;", nxt[1])
        self.assertIn("pause watchdog", nxt[1])
        self.assertIn(f"rm -r {self.t}/back ", nxt[-1])
        self.volumes.clear()
        self.assertIn("is not on this server now", self.take(to=self.t / "b2")["next"][0])


class Given(Case):
    def test_a_directory_an_app_was_given(self):
        media = self.t / "srv" / "media"
        media.mkdir(parents=True)
        d = self.repo / ("b" * 64) / str(media).lstrip("/")
        d.mkdir(parents=True)
        (d / "a.jpg").write_text("a")
        self.new["files"]["paths"].append(str(media))
        self.assertIn("no backup has", self.refused(str(media)), "a path no point calls an app's: the state tree, say")
        self.assertIn("no backup has", self.refused("/var/lib/paas"))
        self.new["files"]["host_dirs"] = [str(media)]
        self.ctx.conf["host_dirs"] = {"media": {"path": str(media), "grants": ["shop/production:rw"]}, "other": {"path": "/x", "grants": ["a/b:rw"]}}
        got = self.take(str(media) + "/")
        self.assertEqual((got["name"], Path(got["to"]).name, Path(got["to"], "a.jpg").read_text()), (str(media), "media", "a"))
        self.assertIn(f"{media}/FILE", got["next"][0])
        self.assertIn("docker stop shop-production-1-web-1;", got["next"][1])


class Before(Case):
    """Backups of 0.25 and older have no recovery points: the first weeks after the upgrade are when they are wanted."""

    def setUp(self):
        super().setUp()
        self.points = []
        given = self.t / "media"
        given.mkdir()
        self.patch(pctl, "host_dir_paths", lambda ctx: [str(given)])
        self.given = str(given)
        self.listed = [
            {"id": "b" * 64, "time": "2026-12-22T01:00:00.123456789Z", "paths": self.new["files"]["paths"]},
            {"id": "a" * 64, "time": "2026-12-22T04:15:02.123456789+03:30", "paths": [*self.old["files"]["paths"], self.given]}]    # 00:45:02 UTC

    def test_the_snapshots_themselves_are_asked(self):
        got = self.take()
        self.assertEqual((got["point"], got["from"], got["sqlite"]), ("snapshot-" + "b" * 8, "2026-12-22T01:00:00Z", 0), "by the time it was, not by its text")
        got = self.take(to=self.t / "b2", since="2026-12-22T00:45")
        self.assertEqual((got["point"], got["from"]), ("snapshot-" + "a" * 8, "2026-12-22T00:45:02Z"))
        self.assertEqual(self.moved[-1][1], (100000, 700000), "Docker's directory says whose ids those were")
        self.assertEqual(filesback.listed(pctl, self.ctx, "snapshot-aaaa")["files_of"], [self.given, VOL])

    def test_one_that_a_point_names_is_not_offered_twice(self):
        self.points = [self.new]
        self.assertEqual([pt["id"] for pt, _env in filesback._points(pctl, self.ctx, None)], [self.new["id"], "snapshot-" + "a" * 8])

    def test_a_point_of_last_month_is_in_last_month_s_repository(self):
        self.points = [{**self.new, "epoch": "epoch-2026-12"}]
        self.patch(pctl, "backup_env", lambda ctx: {"RESTIC_REPOSITORY": "b/epoch-2027-01", "RESTIC_REPOSITORY_BASE": "b", "RESTIC_EPOCH": "monthly"})
        real, seen = self.restic, set()
        self.patch(pctl, "run", lambda cmd, env=None, **kw: (seen.add((env or {}).get("RESTIC_REPOSITORY")), real(cmd, **kw))[1])
        self.assertEqual(self.take()["point"], self.new["id"])
        self.assertEqual(seen - {None}, {"b/epoch-2026-12"})

    def test_each_month_s_repository_is_asked(self):
        envs = [{"RESTIC_REPOSITORY": "r/epoch-2027-01"}, {"RESTIC_REPOSITORY": "r/epoch-2026-12"}]
        real, seen = self.restic, []

        def run(cmd, env=None, **kw):
            if cmd[:2] == ["restic", "snapshots"]:
                seen.append(env["RESTIC_REPOSITORY"])
                if env is envs[0]:
                    return done("", 10, "there is no repository")
            return real(cmd, **kw)
        self.patch(pctl, "run", run)
        self.patch(filesback.hostrestore, "months", lambda p, ctx: envs)
        self.assertEqual(self.take()["point"], "snapshot-" + "b" * 8)
        self.assertEqual(seen, [e["RESTIC_REPOSITORY"] for e in envs])


class Refused(Case):
    def test_only_a_new_directory(self):
        (self.t / "there").mkdir()
        (self.t / "link").symlink_to(self.t / "there")
        for to, why in (("there", "exists"), ("link", "exists"), ("link/x", "a link is refused"), ("nope/x", "is not a directory"), ("there/../x", "absolute path")):
            self.assertIn(why, self.refused(to=f"{self.t}/{to}"), to)
        self.assertIn("absolute path", self.refused(to="back"))
        self.assertFalse([c for c in self.asked if c[:2] == ["restic", "restore"]])

    def test_a_database_has_its_own_command(self):
        self.assertIn("pctl service restore main", self.refused("paas-svc-main-data"))
        self.assertEqual(filesback.listed(pctl, self.ctx, None)["files_of"], [VOL])

    def test_a_name_that_no_backup_has(self):
        said = self.refused("shop/production/uploads")
        self.assertIn(VOL, said)
        self.assertNotIn("svc", said)
        self.points = []
        self.assertIn("[backup] volumes", self.refused())
        self.assertIn("pctl backup run", self.nothing(None))
        self.assertIn("no backup '2025'", self.nothing("2025"))

    def nothing(self, since) -> str:
        with self.assertRaises(pctl.PctlError) as c:
            filesback.listed(pctl, self.ctx, since)
        return str(c.exception)

    def test_not_onto_a_disk_that_it_would_fill(self):
        plain = sum(f.stat().st_size for f in (self.repo / ("b" * 64) / f"{HERE}/{VOL}".lstrip("/")).rglob("*") if f.is_file())
        free = SimpleNamespace(f_bavail=60, f_blocks=100, f_frsize=100)              # 5 of the 100 stay free: 5,500 bytes
        with mock.patch.object(filesback.os, "statvfs", lambda path: free):
            self.new["files"]["sqlite"][0]["bytes"] = 5501 - plain                   # it is there twice for a moment
            self.assertIn("--to on another disk", self.refused())
            self.assertFalse((self.t / "back").exists())
            self.new["files"]["sqlite"][0]["bytes"] -= 1
            self.assertTrue(self.take())

    def test_what_was_cut_off_leaves_nothing(self):
        self.patch(filesback, "_databases", mock.Mock(side_effect=pctl.PctlError("the target went away")))
        self.assertIn("went away", self.refused())
        self.assertFalse((self.t / "back").exists())


class Killed(BaseException):
    """What a `kill -9` leaves undone."""


class InItsPlace(Case):
    """--put-back and --new: a volume that is gone from this server (R14-308). Docker's volumes are directories here."""

    def setUp(self):
        super().setUp()
        self.addCleanup(os.umask, os.umask(0o022))
        self.disk, self.labels, self.users, self.said = self.t / "docker", {}, {}, []
        self.volumes.clear()
        self.patch(pctl, "run", self.docker)
        self.patch(type(self.ctx), "event", lambda ctx, kind, **kw: self.said.append((kind, kw)))
        self.aside = None                        # what is in the one that is being filled, at the moment the app's own is made
        self.spec = {"app": "shop", "env": "production", "compose": {"volumes": {"data": {}, "cache": {}}, "services": {}}, "meta": {"backup_volumes": ["data"]}}
        self.patch(pctl, "stored_spec", lambda ctx, app, env, rid: self.spec)

    def docker(self, cmd, **kw):
        a = cmd[1:]
        if cmd[0] != "docker":
            return self.restic(cmd, **kw)
        self.asked.append(cmd)
        if a[:2] == ["volume", "inspect"]:
            if a[-1] not in self.volumes:
                return done(rc=1, err=f"Error response from daemon: get {a[-1]}: no such volume")
            return done(self.volumes[a[-1]] + "\n" if "-f" in a else json.dumps([{"Mountpoint": self.volumes[a[-1]], "Labels": self.labels[a[-1]]}]))
        if a[:2] == ["volume", "create"]:
            if a[-1] == VOL:
                self.aside = sorted(str(x.relative_to(self.disk / y / "_data")) for y in self.volumes for x in (self.disk / y / "_data").rglob("*"))
            self.make(a[-1], **dict(x.split("=", 1) for i, x in enumerate(a) if a[i - 1] == "--label"))
        if a[:2] == ["volume", "rm"]:
            shutil.rmtree(self.disk / a[-1])
            self.volumes.pop(a[-1])
        if a[0] == "ps":
            return done("\n".join(c for c, v in self.users.items() if f"volume={v}" in a))
        return done()

    def make(self, name, **labels) -> Path:
        at = self.disk / name / "_data"
        at.mkdir(parents=True)
        self.volumes[name], self.labels[name] = str(at), labels
        return at

    def back(self, name="shop/production/data", since=None) -> dict:
        return filesback.put_back(pctl, self.ctx, name, since, "root")

    def refusal(self, name="shop/production/data", new=False) -> str:
        with self.assertRaises(pctl.PctlError) as c:
            filesback.make_new(pctl, self.ctx, name, "root") if new else self.back(name)
        return f"{c.exception} | {c.exception.hint}"

    def test_all_of_it_is_there_from_one_moment_to_the_next(self):
        newvolumes.made(pctl, self.ctx, VOL)                  # a deploy had made it once, and was cut off before its owner had it
        got = self.back()
        at = self.disk / VOL / "_data"
        self.assertEqual(((at / "photo.jpg").read_text(), at.stat().st_mode & 0o777), (self.new["id"], 0o750))
        with contextlib.closing(sqlite3.connect(at / "sub" / "app.db")) as con:
            self.assertEqual(con.execute("SELECT x FROM t").fetchone(), (self.new["id"],))
        self.assertEqual(self.aside, ["log.txt", "photo.jpg", "sub", "sub/app.db"], "whole before Docker heard of the app's volume")
        self.assertEqual(self.labels[VOL], {"paas.app": "shop", "paas.env": "production", "paas.backup": "true"})
        self.assertEqual(sorted(self.volumes), [VOL])
        self.assertEqual([x for x in Path(self.ctx.p["ledger_dir"]).rglob("making-*")], [])
        made = [i for i, c in enumerate(self.asked) if c[:3] == ["docker", "volume", "create"]]
        self.assertIn(["sync"], self.asked[made[0]:made[1]], "on the disk before it is said to be whole")
        self.assertEqual((got["point"], got["as_read"], got["sqlite"]), (self.new["id"], {"log.txt": "written while the backup read it"}, 1))
        self.assertIn("nothing serves in shop/production now", got["next"][0])
        self.assertEqual(self.said, [("recovery.volume_back", {"app": "shop", "env": "production", "volume": "data", "point": self.new["id"], "by": "root"})])
        self.assertIn("its own place", filesback.said(got, pctl.fmt_bytes))

    def test_as_of_an_older_night_on_another_server(self):
        self.patch(type(self.ctx), "active", lambda ctx, app, env: {"release": "r1"})
        got = self.back(VOL, since="2026-12-21")
        self.assertEqual((got["point"], (self.disk / VOL / "_data" / "photo.jpg").read_text()), (self.old["id"],) * 2)
        self.assertEqual(self.moved[-1][1], (100000, 700000))
        self.assertIn("the watchdog starts shop/production", got["next"][0])

    def test_nothing_that_an_app_has_is_written_over(self):
        at = self.make(VOL, **{"paas.app": "shop", "paas.env": "production"})
        (at / "orders").write_text("9")
        self.assertRegex(self.refusal(), r"there are files in it: nothing is written over \| pctl recovery files \S+ --to /a/new/directory")
        (at / "orders").unlink()
        self.users["shop-1"] = VOL
        self.assertIn("a container has it", self.refusal())
        self.assertFalse([c for c in self.asked if c[0] == "restic"])
        self.users.clear()
        self.assertTrue(self.back(), "an empty one that nobody has, as a deploy that was cut off left it")
        self.assertEqual((at / "photo.jpg").read_text(), self.new["id"])

    def test_somebody_made_one_meanwhile(self):
        real = filesback._databases

        def slow(*a):
            (self.make(VOL) / "orders").write_text("1")
            return real(*a)
        self.patch(filesback, "_databases", slow)
        self.assertIn("there are files in it", self.refusal())
        self.assertEqual((sorted(self.volumes), (self.disk / VOL / "_data" / "orders").read_text()), ([VOL], "1"))

    def test_what_goes_wrong_leaves_nothing_behind(self):
        for what, where in ((pctl.PctlError("the target went away"), "_databases"), (KeyboardInterrupt(), "_databases"), (OSError(5, "I/O error"), None)):
            with mock.patch.object(*((filesback, where) if where else (filesback.os, "rename")), side_effect=what), self.assertRaises(type(what)):
                self.back()
            self.assertEqual((self.volumes, [*Path(self.ctx.p["ledger_dir"]).rglob("making-*")]), ({}, []), what)

    def killed(self, when: str) -> None:
        """At once, before anything can be undone."""
        real, undo = os.rename, making.undo

        def rename(a, b):
            if when == "after":
                real(a, b)
            self.patch(making, "undo", lambda *a: [])
            raise Killed
        with mock.patch.object(filesback.os, "rename", rename), self.assertRaises(Killed):
            self.back()
        making.undo = undo

    def test_a_run_that_was_killed(self):
        self.killed("before")
        self.assertEqual(len(self.volumes), 2)
        making.sweep(pctl, self.ctx)
        self.assertEqual(self.volumes, {}, "neither the one that was filled nor the empty one, on which the app would start")
        self.killed("after")
        self.users["shop-1"] = VOL                       # it is whole, and the watchdog started the app on it
        (self.disk / VOL / "_data" / "orders").write_text("1")
        making.sweep(pctl, self.ctx)
        self.assertEqual((sorted(self.volumes), (self.disk / VOL / "_data" / "orders").read_text()), ([VOL], "1"))
        self.assertIsNone(making.unfinished(self.ctx, filesback.PLACING, VOL))

    def test_only_a_volume_of_an_app(self):
        self.assertIn("pctl service restore main", self.refusal("paas-svc-main-data"))
        for x in ("/srv/media", "shop/production", "shop", "paas.shop.production", "other", "shop/production/../x"):
            self.assertIn("is not a volume of an app", self.refusal(x), x)
        self.assertIn("no backup has", self.refusal("shop/production/uploads"))

    def test_docker_does_not_say(self):
        self.patch(pctl, "run", lambda cmd, **kw: done(rc=1, err="Cannot connect to the Docker daemon"))
        self.assertIn("Docker does not say whether", self.refusal())

    def test_not_while_its_own_may_be_on_a_disk_that_is_away(self):
        self.patch(filesback.lostdata, "not_on_another_disk", mock.Mock(side_effect=pctl.PctlError("mount it")))
        self.assertIn("mount it", self.refusal())
        self.assertIn("mount it", self.refusal(new=True))
        self.assertEqual((self.volumes, self.asked), ({}, []))

    def test_a_disk_that_it_would_fill(self):
        with mock.patch.object(filesback.os, "statvfs", lambda path: SimpleNamespace(f_bavail=6, f_blocks=100, f_frsize=100)):
            self.assertIn("pctl capacity", self.refusal())
        self.assertEqual(self.volumes, {})

    def test_an_empty_one_when_nobody_needs_what_was_in_it(self):
        filled = []
        self.patch(newvolumes, "fill", lambda p, ctx, spec, names, labels: filled.append((spec, names, labels)))
        for vol, kept in (("data", "true"), ("cache", "false")):
            name, of = f"paas.shop.production.{vol}", {"paas.app": "shop", "paas.env": "production"}
            got = filesback.make_new(pctl, self.ctx, f"shop/production/{vol}", "root")
            self.assertEqual((self.labels[name], filled.pop()), ({**of, "paas.backup": kept}, (self.spec, {vol: name}, of)))
            self.assertIn("is there again, new and empty", filesback.said(got, pctl.fmt_bytes))
            self.assertEqual(self.said.pop(), ("recovery.volume_new", {"app": "shop", "env": "production", "volume": vol, "by": "root"}))
            self.assertIsNone(making.unfinished(self.ctx, newvolumes.NOTE, name))
        self.assertIn("is here: nothing was done", self.refusal(new=True))
        self.assertIn("has a volume uploads", self.refusal("shop/production/uploads", new=True))

    def test_its_image_is_not_here(self):
        self.patch(newvolumes, "fill", mock.Mock(side_effect=pctl.PctlError("No such image")))
        filesback.make_new(pctl, self.ctx, VOL, "root")
        self.assertEqual(sorted(self.volumes), [VOL])
        self.assertIsNotNone(making.unfinished(self.ctx, newvolumes.NOTE, VOL), "it gets its owner with the next deploy")


@asroot.asks
class Cli(Case):
    def cli(self, *a) -> tuple[int, str]:
        out, said = io.StringIO(), []
        self.patch(pctl, "log", lambda level, msg, **kw: said.append(f"{msg} {kw}"))
        with contextlib.redirect_stdout(out), mock.patch.object(pctl, "Ctx", lambda *a, **k: self.ctx):
            rc = pctl.main(["recovery", "files", *a])
        return rc, out.getvalue() + "\n".join(said)

    def test_what_is_there_then_one_of_them(self):
        rc, said = self.cli()
        self.assertEqual((rc, VOL in said, "svc" in said), (0, True, False), said)
        rc, said = self.cli(VOL, "--to", f"{self.t}/back", "--from", "2026-12-21")
        self.assertEqual((rc, self.old["id"] in said, f"{self.t}/back/{VOL}" in said, "1 SQLite file as SQLite copied it" in said), (0, True, True, True), said)
        for half in ((VOL,), ("--to", "/x")):
            rc, said = self.cli(*half)
            self.assertEqual((rc, "NAME --to" in said), (1, True), said)

    def test_a_night_on_which_some_of_them_were_not_here(self):
        """The disk of Docker's data was not mounted, and the newest point had the files of nothing: the list was empty (R14-308)."""
        self.new.update(status="partial")
        self.new["files"]["paths"] = [f"{HERE}/paas.blog.production.up/_data"]
        self.old.update(status="partial")
        older = self.night("rp-20261220T031502Z-cccccccc", "2026-12-20T03:15:02Z", "c" * 64, THERE, 100000)
        older["files"]["paths"].append("/x/volumes/paas.old.production.data/_data")
        self.points.append(older)
        got = filesback.listed(pctl, self.ctx, None)
        self.assertEqual((got["point"], got["files_of"], got["older"]), (self.new["id"], ["paas.blog.production.up", "paas.old.production.data", VOL],
                                                                         {"paas.old.production.data": older["id"], VOL: self.old["id"]}))
        rc, said = self.cli()
        self.assertIn(f"has the files of\n  paas.blog.production.up\nand it was made without these, which one before it has:\n"
                      f"  paas.old.production.data   {older['id']}\n  {VOL}   {self.old['id']}\n", said)
        self.assertEqual(filesback.listed(pctl, self.ctx, "2026-12-22"), {"point": self.new["id"], "from": self.new["ts"], "files_of": ["paas.blog.production.up"]})
        self.new["files"]["paths"] = []
        self.assertIn("has the files of\n  no app\nand", self.cli()[1])
        self.old.update(status="complete")
        self.assertEqual(filesback.listed(pctl, self.ctx, None)["files_of"], [VOL], "what only a point before a whole one has is of something that is no more")

    def test_one_that_is_gone(self):
        did = []
        self.patch(filesback, "put_back", lambda p, ctx, name, since, who: did.append((name, since)) or {"new": True, "volume": name, "next": []})
        self.patch(filesback, "make_new", lambda p, ctx, name, who: did.append((name, "new")) or {"new": True, "volume": name, "next": []})
        for a, want in ((("s/p/v", "--put-back"), ("s/p/v", None)), (("s/p/v", "--put-back", "--from", "rp-1"), ("s/p/v", "rp-1")), (("s/p/v", "--new"), ("s/p/v", "new"))):
            self.assertEqual((self.cli(*a)[0], did.pop()), (0, want))
        for a in (("--new",), ("--put-back",), ("s/p/v", "--new", "--put-back"), ("s/p/v", "--new", "--from", "x"), ("s/p/v", "--put-back", "--to", "/x")):
            rc, said = self.cli(*a)
            self.assertEqual((rc, "--put-back [--from POINT], or --new" in said, did), (1, True, []), a)


class Asked(unittest.TestCase):
    def test_the_doctor_names_both_ways(self):
        """Up to 0.26 its one advice was to read the watchdog's log."""
        cause, ways = bringback._missing(pctl, None, "shop", 'external volume "paas.shop.production.data" not found')
        self.assertEqual((cause, [w["command"] for w in ways]), ("Its volume was removed from this server", [
            "pctl recovery files shop/production/data --put-back", "pctl recovery files shop/production/data --new"]))
        self.assertIn("only when nobody needs what was in it", ways[1]["why"])
        for said in ("", "dependency failed to start: container x is unhealthy", 'network "paas.shop.production.data" not found'):
            self.assertEqual(bringback._missing(pctl, None, "shop", said), ("", []), said)


if __name__ == "__main__":
    unittest.main()
